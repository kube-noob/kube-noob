"""`posture detections` (G679): rules for the audit log, over recordings of attacks.

scripts/record_attacks.py makes the recordings on a real cluster; tests/data/sigma_answers.json holds what the reference
implementation of Sigma says of 600 random rules over 40 real audit events."""

from __future__ import annotations

import datetime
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
    "requestObject": {
        "kind": "Pod", "note": "one\ntwo", "day": "2026-12-26", "metadata": {"name": "x"}, "spec": {"containers": [
        {"name": "a", "image": "registry.example/a:1"},
        {"name": "b", "image": "registry.example/b*", "securityContext": {"privileged": True}}]}},
    "annotations": {"authorization.k8s.io/decision": "allow"}}  # fmt: skip


def rule(detection: Any, title: str = "one", **more: Any) -> Obj:
    if "condition" not in detection:
        detection = {"sel": detection, "condition": "sel"}
    source = {"product": "kubernetes", "service": "audit"}
    return {"title": title, "id": title, "logsource": source, "detection": detection, **more}


def fires(detection: Any, event: Obj = EVENT) -> bool:
    said = detections._read(rule(detection)["detection"], detections._Names({})).test(detections._Line(event))
    assert said is not None
    return said


def files(*rules: Obj) -> list[Any]:
    return [("r.yml", load_documents("\n---\n".join(json.dumps(r) for r in rules)))]


def ask(*rules: Obj, names: dict[str, str] | None = None, accepted: tuple[str, ...] = ()) -> Obj:
    return detections.report(files(*rules), names or {}, accepted)


# ------------------------------------------------------------------------------------------------- the rules


def test_the_reference_implementation_says_the_same() -> None:
    held = json.loads((ROOT / "tests" / "data" / "sigma_answers.json").read_text(encoding="utf-8"))
    lines = [detections._Line(e, whole=True) for e in held["events"]]
    fired = 0
    for detection, answers in held["rules"]:
        part = detections._read(detection, detections._Names({}))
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
    ({"objectRef.resource|startswith|fieldref": "requestObject.kind"}, True),
    ({"user.username|startswith|fieldref": "user.username"}, True),
    ({"requestURI|startswith|fieldref": "objectRef.namespace"}, False),
    ({"requestURI|endswith|fieldref": "objectRef.resource"}, True),
    ({"requestURI|contains|fieldref": "objectRef.namespace"}, True),
    # A truth value is no number, and a number none.
    ({"requestObject.spec.containers.securityContext.privileged": 1}, False), ({"responseStatus.code": True}, False),
    ({"requestObject.note|re": "^two$"}, False), ({"requestObject.note|re|m": "^two$"}, True),
    ({"requestObject.note|re": "one.two"}, False), ({"requestObject.note|re|s": "one.two"}, True),
    ({"requestObject.day": datetime.date(2026, 12, 26)}, True),
    ({"requestObject.day": datetime.date(2026, 12, 27)}, False),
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
    ({"requestURI|contains|fieldref": "objectRef.namespace"}, True),
    ({"requestURI|endswith|fieldref": "objectRef.resource"}, True), ({"verb|startswith|fieldref": "verb"}, True),
    ({"apiVersion|endswith|fieldref": "objectRef.apiVersion"}, True), ({"verb|cased|fieldref": "level"}, False),
    ({"requestURI|startswith|fieldref": "objectRef.resource"}, False),
    # A truth value is `true`, as the log has it, and no number.
    ({"requestObject.spec.containers.securityContext.privileged|re": "^true$"}, True),
    ({"requestObject.spec.containers.securityContext.privileged|cased": "true"}, True),
    ({"requestObject.spec.containers.securityContext.privileged|gte": 1}, False),
    ({"requestObject|contains": '"privileged":true'}, True), ({"responseStatus.code": True}, False),
    ({"userAgent|re|m": "^kubectl"}, True), ({"userAgent|re|s": "kube.*1$"}, True),
    ({"|all": ["kubectl", "shop"]}, True), ({"|all": ["kubectl", "no such word"]}, False),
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
    ({"verb|exists": "yes"}, "takes true or false"), ({"verb|lt": "1e999x"}, "takes a number"),
    ({"requestObject.spec.containers[0].name": "a"}, "as requestObject.spec.containers.name"),
    ({"sel": {"verb": "get"}, "condition": ["sel", 5]}, "without a condition"),
    ({"verb": "get", "|re": "x"}, "search words with a modifier"),
])  # fmt: skip
def test_a_rule_that_cannot_be_run_is_said_to_be(detection: Any, said: str) -> None:
    r = ask(rule(detection), *_ours())
    assert r["verdict"] == "not-determined" and detections.exit_code(r) == 5
    assert said in r["notDetermined"][0]["what"] and r["rules"][0]["state"] == "not-run"
    assert ask(rule(detection), *_ours(), accepted=(r["notDetermined"][0]["acceptAs"],))["verdict"] == "ok"


def test_rules_for_other_logs_are_left_out() -> None:
    other = {**rule({"verb": "get"}), "logsource": {"product": "windows"}}
    r = ask(other, {"kind": "ConfigMap"}, *_ours())
    assert r["verdict"] == "ok" and r["otherDocuments"] == 2
    assert "no rule in the files" in str(ask(other)["notDetermined"])
    assert "no rule in the files" in str(detections.on_a_log(files(other), {}, [json.dumps(EVENT)])["notDetermined"])


@pytest.mark.parametrize(("source", "ours"), [
    ({"product": "kubernetes", "service": "audit"}, True), ({"product": "Kubernetes"}, True),
    ({"category": "application", "product": "kubernetes", "service": "audit"}, True),
    ({"product": "kubernetes", "service": "kube-audit"}, True), ({"category": "kubernetes", "service": "audit"}, True),
    ({"product": "kubernetes", "service": "etcd"}, None), (None, None), ("audit", None), ({"product": "aws"}, False),
    ({"service": "auditd", "product": "linux"}, False), ({"product": "k8s", "service": "audit"}, None),
    ({"service": "k8s_audit"}, None), ({"product": "k8s", "service": "events"}, False),
])  # fmt: skip
def test_which_rules_are_for_this_log(source: Any, ours: bool | None) -> None:
    assert detections._is_ours(source) is ours
    if ours is None:
        r = ask({**rule({"verb": "get"}, "whose"), "logsource": source}, *_ours())
        assert "whose: its logsource does not say" in r["notDetermined"][0]["what"]


def test_one_file_that_gives_a_part_to_all_its_rules() -> None:
    source = {"product": "kubernetes", "service": "audit"}
    top = {"action": "global", "title": "exec", "level": "high", "logsource": source,
           "detection": {"condition": "sel"}}  # fmt: skip
    one = {"detection": {"sel": {"objectRef.subresource": "exec"}}}
    two = {"action": "repeat", "title": "port", "detection": {"sel": {"objectRef.subresource": "portforward"}}}
    held, others = detections.rules(files(top, one, two, {"action": "reset"}, one), detections._Names({}))
    assert [(r.title, bool(r.part)) for r in held[:2]] == [("exec", True), ("port", True)] and others == 0
    assert held[2].title == "r.yml" and "logsource" in held[2].unread
    seen = {a["id"] for a in ask(top, one, two)["attacks"] if a["seenBy"]}
    assert seen == {"shell-in-a-pod", "pod-with-the-node", "way-to-a-database"}
    # What is given to all of them wins over the rule, and a second one takes the place of the first.
    loud = {"action": "global", "level": "low", "logsource": source}
    held, _ = detections.rules(files(top, loud, rule({"verb": "get"}, "mine", level="high")), detections._Names({}))
    assert [(r.title, r.level) for r in held] == [("mine", "low")]
    # A filter and a correlation are given nothing, and so are no rules.
    less = {"title": "less", "filter": {"rules": ["exec"], "sel": {"verb": "x"}, "condition": "sel"}}
    many = {"title": "many", "correlation": {"type": "event_count", "rules": ["mine"]}}
    held, _ = detections.rules(files(top, less, many), detections._Names({}))
    assert [(r.title, r.part) for r in held] == [("less", None), ("many", None)]
    odd = {**rule({"verb": "get"}, "odd"), "action": "globl"}
    assert "it has the action 'globl'" in ask(odd)["notDetermined"][0]["what"]
    assert "it has the action 'Reset'" in str(ask(loud, {"action": "Reset"}, *_ours())["notDetermined"])
    r = ask({"action": "deploy", "name": "site"}, *_ours())
    assert r["verdict"] == "ok" and r["otherDocuments"] == 1
    shared = "action: global\nlevel: low\nlevel: high\n---\n" + json.dumps(rule({"verb": "get"}))
    assert "gives level twice" in str(detections.report([("r.yml", load_documents(shared))], {})["notDetermined"])
    again = shared + "\n---\naction: repeat\ntitle: two\n"
    said = [x["what"] for x in detections.report([("r.yml", load_documents(again))], {})["notDetermined"]]
    assert len(said) == 2 and all("gives level twice" in x for x in said)
    text = "title: t\nlogsource: {product: kubernetes}\ndetection:\n  s: {verb: get, verb: list}\n  condition: s\n"
    r = detections.report([("r.yml", load_documents(text))], {})
    assert "gives detection.s.verb twice" in r["notDetermined"][0]["what"]


@pytest.mark.parametrize(("docs", "made"), json.loads(
    (ROOT / "tests" / "data" / "sigma_files.json").read_text(encoding="utf-8")))  # fmt: skip
def test_the_reference_implementation_makes_the_same_rules_of_a_file(docs: list[Obj], made: list[Obj]) -> None:
    ((_, held),) = files(*docs)
    assert [o for o, _ in detections._whole(held)] == made


def test_rules_that_belong_to_others() -> None:
    base = rule({"objectRef.subresource": "exec"}, "exec")
    joined = {"title": "many", "correlation": {"type": "event_count", "rules": ["exec"]}}
    for order in ([base, joined], [joined, base]):
        r = ask(*order)
        said = [x["what"] for x in r["notDetermined"]]
        assert any("many: it joins several events" in x for x in said)
        assert any("exec: it only feeds many" in x for x in said) and not any(a["seenBy"] for a in r["attacks"])
    # A rule may be called by its id or by its name, whichever it has besides, and an id is no matter of case.
    known = "0d5f8c1e-5a0e-4a63-9a53-6f1f1f6b0a01"
    both = {**base, "id": known, "name": "exec_base"}
    for called in ("exec_base", known, known.upper()):
        many = {"title": "many", "correlation": {"type": "event_count", "rules": [called]}}
        for order in ([both, many], [many, both]):
            r = ask(*order)
            assert any("exec: it only feeds many" in x["what"] for x in r["notDetermined"]), (called, order)
            assert not any(a["seenBy"] for a in r["attacks"])
    alone = {**joined, "correlation": {**joined["correlation"], "generate": True}}
    assert any(a["seenBy"] for a in ask(base, alone)["attacks"])
    less = {"title": "not eve", "filter": {"rules": ["exec"], "sel": {"user.username": "eve"}, "condition": "sel"}}
    assert "takes something out of other rules" in ask(base, less)["notDetermined"][0]["what"]
    # One that joins rules for another log is no concern of this one.
    windows = {**rule({"EventID": 1}, "logon"), "logsource": {"product": "windows"}}
    more = {"title": "many", "correlation": {"type": "event_count", "rules": ["logon"]}}
    top = {"title": "top", "correlation": {"type": "temporal", "rules": ["many"]}}
    for order in ([windows, {**more, "name": "many"}, top], [top, {**more, "name": "many"}, windows]):
        r = ask(*order, *_ours())
        assert r["verdict"] == "ok" and r["otherDocuments"] == 3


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


def test_a_rule_that_almost_sees_it() -> None:
    # kubectl opens a shell with a `get` now, and rules ask for `create`.
    r = ask(rule({"verb": "create", "objectRef.resource": "pods", "objectRef.subresource": "exec"}, "exec"))
    f = {f["objects"][0]: f for f in r["findings"]}
    assert f["shell-in-a-pod"]["almost"] == ["exec would see it but for verb, which is get"]
    assert f["all-secrets"]["almost"] == [] and r["rules"][0]["state"] == "silent"
    assert "almost: exec would see it but for verb, which is get" in detections.text(r)
    assert "fire on none of the recorded attacks: exec" in detections.text(r)
    # What the recording does not keep
    r = ask(
        rule({"objectRef.resource": "secrets", "requestObject.type": "kubernetes.io/service-account-token"}, "kind")
    )
    f = {f["objects"][0]: f for f in r["findings"]}
    assert "does not keep" in f["token-that-never-ends"]["almost"][0]
    r = ask(rule({"verb|base64": "x"}, "odd"))
    assert "no rule that was run sees" in r["findings"][0]["title"]


def test_almost_is_said_of_few_attacks_and_not_of_another_rule() -> None:
    # Without the resource it is a rule about every `delete`, and without the code it is one that sees nearly all.
    for detection in ({"verb": "delete", "objectRef.resource": "leases"}, {"stage": "Panic"}):
        r = ask(rule(detection, "far"))
        assert all(f["almost"] == [] for f in r["findings"]), detection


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


def on(rules: list[Obj], *events: Any, accepted: tuple[str, ...] = (), names: dict[str, str] | None = None) -> Obj:
    lines = [e if isinstance(e, str) else json.dumps(e) for e in events]
    return detections.on_a_log(files(*rules), names or {}, lines, accepted)


def test_a_log_of_your_own() -> None:
    r = on(_ours(), EVENT, EVENT, "")
    assert r["verdict"] == "at-risk" and r["events"] == 2
    f = next(f for f in r["findings"] if f["objects"] and "privileged" in f["title"])
    assert f["count"] == 2 and f["lines"][0]["user"] == "system:serviceaccount:build:ci" and f["severity"] == "high"
    assert len(f["lines"]) == 1
    said = detections.text(r)
    assert "A privileged container: 2 lines" in said and "system:serviceaccount:build:ci create pods shop" in said
    quiet = {**EVENT, "verb": "get", "userAgent": "app/1"}
    assert on([rule({"verb": "delete"})], quiet)["verdict"] == "ok"
    r = on([rule({"verb": "delete"})], EVENT, "no json")
    assert r["verdict"] == "not-determined" and "1 line of the log cannot be read" in str(r["notDetermined"])
    assert "no audit event" in str(on([rule({"verb": "x"})])["notDetermined"])
    for level, severity in (("critical", "high"), ("medium", "medium"), ("low", "low"), ("", "low")):
        assert on([rule({"verb": "create"}, level=level)], EVENT)["findings"][0]["severity"] == severity
    dirty = {**EVENT, "user": {"username": "eve\x1b[2J"}}
    assert "\x1b" not in detections.text(on([rule({"verb": "create"})], dirty))


@pytest.mark.parametrize("change", [
    {"user": {"username": "eve"}}, {"impersonatedUser": {"username": "admin", "groups": ["system:masters"]}},
    {"verb": "update"}, {"objectRef": {**EVENT["objectRef"], "namespace": "prod"}},
    {"objectRef": {**EVENT["objectRef"], "name": "x" * 300}},
])  # fmt: skip
def test_what_was_accepted_is_what_those_did(change: Obj) -> None:
    wide = [rule({"requestObject.kind": "Pod"})]
    key = (on(wide, EVENT)["findings"][0]["acceptAs"],)
    assert on(wide, EVENT, EVENT, accepted=key)["verdict"] == "ok"
    r = on(wide, EVENT, {**EVENT, **change}, accepted=key)
    assert r["verdict"] == "at-risk" and "nothing here is accepted as" in str(r["notDetermined"])
    if "impersonatedUser" in change:
        assert 'acting as admin in ["system:masters"]' in detections.text(r)
    if len(str(change)) > 300:  # what differs only at the end of a long name is something else
        other = {**EVENT, "objectRef": {**EVENT["objectRef"], "name": "x" * 299 + "y"}}
        assert on(wide, {**EVENT, **change})["findings"][0]["acceptAs"] != on(wide, other)["findings"][0]["acceptAs"]


def test_a_log_that_does_not_keep_the_objects() -> None:
    bare = {**{k: v for k, v in EVENT.items() if k != "requestObject"}, "level": "Metadata"}
    asks = [rule({"objectRef.resource": "pods", "requestObject.spec.hostPID": True})]
    other = {
        **EVENT,
        "objectRef": {"resource": "configmaps", "namespace": "shop"},
        "requestObject": {"kind": "ConfigMap"},
    }
    for lines in ([bare], [other, bare], [{**bare, "requestObject": None}]):
        r = on(asks, *lines)
        assert r["verdict"] == "not-determined" and "not known for 1 line, such as create pods shop by system" in str(
            r
        ), r
    key = (r["notDetermined"][0]["acceptAs"],)
    assert on(asks, bare, bare, accepted=key)["verdict"] == "ok"
    assert on(asks, bare, {**bare, "verb": "update"}, accepted=key)["verdict"] == "not-determined"
    # It is known where the rest of the rule is not so, where nobody sends an object, and where the policy keeps them.
    for line in ({**bare, "objectRef": {"resource": "secrets"}}, {**bare, "verb": "get"}, {**bare, "level": "Request"}):
        assert on(asks, line)["verdict"] == "ok"
    two = {"sel": {"verb": "create"}, "no": {"requestObject.spec.hostPID": True}, "condition": "sel and not no"}
    for detection in (two, ['"hostPID":true'], {"requestObject.kind": None}, {"requestObject.kind|exists": False},
                      {"verb|fieldref": "requestObject.kind"}, {"requestObject.kind|neq": "Pod"}):  # fmt: skip
        assert on([rule(detection)], bare)["verdict"] == "not-determined", detection
    assert on([rule({"responseObject.kind": "Pod"})], EVENT)["verdict"] == "not-determined"
    assert on([rule({"responseObject.kind": "Pod"})], {**EVENT, "level": "RequestResponse"})["verdict"] == "ok"


def test_an_event_that_was_too_large_for_the_log() -> None:
    # The API server takes both objects out of such an event, whatever the policy says: a pod can be padded up to that.
    kept = {k: v for k, v in EVENT.items() if k != "requestObject"}
    asks = [rule({"objectRef.resource": "pods", "requestObject.spec.containers.securityContext.privileged": True})]
    for level in ("Request", "RequestResponse"):
        cut = {**kept, "level": level, "annotations": {"audit.k8s.io/truncated": "true"}}
        r = on(asks, cut)
        assert r["verdict"] == "not-determined" and "it was too large" in r["notDetermined"][0]["what"], level
        assert on([rule({"responseObject.kind": "Pod"})], cut)["verdict"] == "not-determined"
        assert on(asks, {**cut, "annotations": {"audit.k8s.io/truncated": "false"}})["verdict"] == "ok"
        assert on(asks, {**cut, "requestObject": EVENT["requestObject"]})["verdict"] == "at-risk"
        # What was accepted is that event, and neither another account's nor what the policy leaves out.
        key = (r["notDetermined"][0]["acceptAs"],)
        assert on(asks, cut, cut, accepted=key)["verdict"] == "ok"
        assert on(asks, cut, {**cut, "user": {"username": "eve"}}, accepted=key)["verdict"] == "not-determined"
        assert on(asks, {**cut, "auditID": "b"}, accepted=key)["verdict"] == "not-determined"  # it has no name to go by
        both = on(asks, cut, {**kept, "level": "Metadata"}, accepted=key)
        assert both["verdict"] == "not-determined" and "for 1 line" in both["notDetermined"][0]["what"]
        assert "the audit policy does not keep" in both["notDetermined"][0]["what"]


def test_what_a_log_cannot_say_is_among_the_limits() -> None:
    r = on([rule({"verb": "list", "objectRef.resource": "secrets"})], EVENT)
    assert r["verdict"] == "ok" and "a request that the policy does not log at all" in detections.text(r)
    assert "A search word is looked for in what the log holds" in detections.text(r)


def test_a_log_that_is_not_all_there() -> None:
    reads = rule({"verb": "list", "objectRef.resource": "secrets"}, "reads")
    writes = rule({"verb": "delete"}, "writes")
    quiet = {**EVENT, "verb": "update"}
    admin = {"category": "kube-audit-admin", "properties": {"log": json.dumps(quiet)}}
    r = on([reads, writes], admin)
    # One entry for the one cause, with the rules that it touches
    (said,) = [x["what"] for x in r["notDetermined"]]
    assert r["verdict"] == "not-determined" and said.endswith("get and list (export kube-audit), and 1 rule can be "
                                                              "about one: reads")  # fmt: skip
    watches = rule({"verb": "watch"}, "watches")
    assert on([writes, watches], admin)["verdict"] == "ok"
    page = {"events": [{"message": json.dumps(quiet)}], "nextToken": "more"}
    r = on([writes], page)
    assert r["verdict"] == "not-determined" and "one page" in r["notDetermined"][0]["what"]
    assert on([writes], page, accepted=("one-page",))["verdict"] == "ok"


def test_a_field_that_whoever_ships_the_log_adds() -> None:
    asks = [rule({"cluster": "prod", "verb": "create"}, "ours")]
    assert "can never fire: no audit event has a field cluster" in str(on(asks, EVENT)["notDetermined"])
    assert on(asks, {**EVENT, "cluster": "prod"})["findings"][0]["count"] == 1
    assert on(asks, {**EVENT, "cluster": "test"})["verdict"] == "ok"
    # It is dead for another reason as well, or for one field of two.
    dead = [rule({"cluster": "prod", "responseStatus.code": "ALLOW"})]
    assert "is a number, and never 'ALLOW'" in str(on(dead, {**EVENT, "cluster": "prod"})["notDetermined"])
    some = [rule({"cluster": "prod", "region": "eu"})]
    said = str(on(some, {**EVENT, "cluster": "prod"})["notDetermined"])
    assert "no audit event has a field region" in said and "field cluster" not in said
    assert on(some, {**EVENT, "cluster": "test", "region": "us"})["verdict"] == "ok"
    same = [rule({"cluster|fieldref": "region"})]
    assert on(same, {**EVENT, "cluster": "a", "region": "a"})["findings"][0]["count"] == 1
    assert on(same, {**EVENT, "cluster": "a", "region": "b"})["verdict"] == "ok"
    dotted = [rule({"kubernetes.cluster": "prod", "verb": "create"})]
    assert on(dotted, {**EVENT, "kubernetes.cluster": "dev"})["verdict"] == "ok"
    assert on(dotted, {**EVENT, "kubernetes.cluster": "prod"})["findings"][0]["count"] == 1
    assert "can never fire" in str(on(dotted, {**EVENT, "kubernetes.clusters": "dev"})["notDetermined"])
    # A field below one that every event has is not made so.
    for line in (EVENT, {**EVENT, "cluster": "prod"}):
        assert "can never fire" in str(on([rule({"user.name": "x"})], line)["notDetermined"])
    prefix = {"kubernetes.audit.": ""}
    asks = [rule({"kubernetes.audit.verb": "create", "kubernetes.audit.objectRef.resource": "pods"})]
    assert on(asks, EVENT, names=prefix)["findings"][0]["count"] == 1
    r = on(asks, EVENT, names={**prefix, "other": "verb"})
    assert r["mapsNotUsed"] == ["other"] and "--map names: other" in detections.text(r)
    # The longest prefix counts, and a field on the right side is one too.
    asks = [rule({"k8s.audit.who": "system:serviceaccount:build:ci"})]
    longer = {"k8s.": "annotations.", "k8s.audit.": "user.", "k8s.audit.who": "user.username"}
    assert on(asks, EVENT, names=longer)["findings"][0]["count"] == 1
    asks = [rule({"k8s.audit.username": "system:serviceaccount:build:ci"})]
    assert on(asks, EVENT, names=longer)["findings"][0]["count"] == 1
    asks = [rule({"objectRef.namespace|fieldref": "ns"})]
    assert on(asks, EVENT, names={"ns": "requestObject.metadata.namespace"})["verdict"] == "ok"
    assert on(asks, EVENT, names={"ns": "objectRef.namespace"})["findings"][0]["count"] == 1


def test_strange_values_are_no_crash() -> None:
    huge = json.dumps(EVENT).replace("201", "9" * 400)
    assert on([rule({"responseStatus.code|gte": 200})], huge)["verdict"] == "at-risk"
    for value in (None, [], {}, "x", 5, [[None]], {"a": []}):
        for key in ("user", "objectRef", "responseStatus", "requestObject", "impersonatedUser", "sourceIPs", "level"):
            on(_ours(), {**EVENT, key: value})


def test_a_pattern_that_takes_too_long_ends_the_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    left = [1]

    class Meter:
        def __init__(self, *_: Any) -> None:
            left[0] -= 1

        def spend(self, steps: int) -> None:
            if left[0] < 0:
                raise detections.re2.Re2Unsupported("more work than is followed here")

    monkeypatch.setattr(detections.re2, "Meter", Meter)
    r = on([rule({"verb": "c*e"})], EVENT, EVENT)
    # What it found until then is said all the same.
    assert r["verdict"] == "at-risk" and r["findings"][0]["count"] == 1
    assert "takes too long" in r["notDetermined"][0]["what"] and len(r["notDetermined"]) == 1


def test_a_pattern_that_takes_too_long_over_the_recordings(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = [0]
    real = detections._like

    def slow(pattern: list[int], text: str) -> bool:
        if text == "exec" and -1 in pattern:
            calls[0] += 1
            if calls[0] > 1:
                raise detections.re2.Re2Unsupported("more work than is followed here")
        return real(pattern, text)

    monkeypatch.setattr(detections, "_like", slow)
    r = ask(rule({"objectRef.subresource": "ex?c"}, "slow"), *_ours())
    # What it saw until then is no answer, and it does not begin again.
    assert calls[0] == 2 and "slow" not in str(r["attacks"])
    told = r["rules"][0]
    assert (told["state"], told["attacksSeen"], told["ordinaryRequests"]) == ("not-run", 0, 0)
    assert "slow: one of its patterns takes too long" in r["notDetermined"][0]["what"]


def test_it_stops_at_the_time_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    from kube_noob import limits

    said: list[str] = []
    monkeypatch.setattr(limits, "check_time", lambda where, **_: said.append(where))
    ask(rule({"verb": "get"}))
    assert "running the rules over the recordings" in said
    said.clear()
    on([rule({"verb": "get"})], *[EVENT] * 5000)
    assert "running the rules over the log" in said


def test_a_rule_larger_than_any_is_not_run() -> None:
    many = [f"w{i}" for i in range(detections.MAX_PARTS + 1)]
    for detection in ({"sel": many, "condition": "sel"},
                      {**{w: {"verb": "get"} for w in many}, "condition": "w1"}):  # fmt: skip
        assert "more than 1000" in ask(rule(detection), *_ours())["notDetermined"][0]["what"]


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    line = ["posture", "detections"]
    assert cli.main(line) == 0
    said = capsys.readouterr().out
    assert "21 attacks, recorded on Kubernetes" in said and "guard-taken-away: Deletes the binding" in said
    assert cli.main([*line, "-r", str(OURS)]) == 0
    assert "23 rules, and 21 of 21 attacks are seen" in capsys.readouterr().out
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
    for wrong in (["--map", "a=b"], ["--accept", "x"], ["--export", str(tmp_path / "out")],
                  ["-r", str(OURS), "--map", "x"],
                  ["-r", str(OURS), "--export", "y"], ["-r", str(OURS), "--map", "a.=b"],
                  ["-r", str(OURS), "--map", "a="], ["-r", str(OURS), "--map", "a=b."]):  # fmt: skip
        assert cli.main([*line, *wrong]) == 2
        capsys.readouterr()

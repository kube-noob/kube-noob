"""`posture first-seen` (G680): what an account did that it never did before, held to the recorded attacks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli, detections, firstseen
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
CI = "system:serviceaccount:build:ci"


def ev(verb: str, kind: str = "", ns: str = "", name: str = "", who: str = CI, day: int = 1, code: int = 200,
       **more: Any) -> Obj:  # fmt: skip
    kind, _, sub = kind.partition("/")
    resource, _, group = kind.partition(".")
    ref = {"resource": resource, "apiGroup": group, "subresource": sub, "namespace": ns, "name": name}
    ev.n = n = getattr(ev, "n", 0) + 1  # type: ignore[attr-defined]
    at = f"2026-12-{day:02}T10:00:00.{n % 1000000:06}Z"
    out: Obj = {
        "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": f"id-{n}",
        "stage": "ResponseComplete", "requestURI": "/api", "verb": verb, "user": {"username": who},
        "sourceIPs": ["10.0.0.1"], "userAgent": "app/1", "responseStatus": {"code": code},
        "requestReceivedTimestamp": at, "stageTimestamp": at}  # fmt: skip
    if resource:
        out["objectRef"] = {k: v for k, v in ref.items() if v}
    return {**out, **more}


def said(past: list[Obj], log: list[Obj], accepted: tuple[str, ...] = ()) -> Obj:
    r, _ = firstseen.report(firstseen.learn(map(json.dumps, past)), map(json.dumps, log), accepted)
    return r


def news(past: list[Obj], log: list[Obj]) -> list[tuple[str, str]]:
    return [(n["severity"], n["what"]) for f in said(past, log)["findings"] for n in f["new"]]


#: Something that everybody does, so that the past holds a read
USUAL = [ev("list", "pods", "build"), ev("get", "configmaps", "build", "settings")]


# ------------------------------------------------------------------------------------------------- real attacks


def test_it_finds_the_attacker_in_every_recorded_attack() -> None:
    _, tapes = detections.recordings()
    (ordinary,) = [t for t in tapes if not t.attack]
    beside = {}
    for t in tapes:
        if not t.attack:
            continue
        r = said(ordinary.lines, t.lines)
        his = {f["objects"][0] for f in r["findings"] if t.attack & {x for n in f["new"] for x in n["auditIDs"]}}
        assert len(his) == 1, t.id
        beside[t.id] = [f["objects"][0] for f in r["findings"] if f["objects"][0] not in his]
    assert len(beside) == 21
    # Two controllers did what the attack gave them to do, and the minute of ordinary work had no such work.
    assert {k: v for k, v in beside.items() if v} == {
        "agent-on-every-node": ["system:serviceaccount:kube-system:daemon-set-controller"],
        "token-that-never-ends": ["system:kube-controller-manager"]}  # fmt: skip


def test_the_same_work_again_is_nothing_new() -> None:
    _, tapes = detections.recordings()
    (ordinary,) = [t for t in tapes if not t.attack]
    later = [{**x, "requestReceivedTimestamp": x["requestReceivedTimestamp"].replace("2026", "2027")}
             for x in ordinary.lines]  # fmt: skip
    r = said(ordinary.lines, later)
    assert r["verdict"] == "ok" and r["otherNew"] == {} and r["findings"] == []


# ------------------------------------------------------------------------------------------------- what is new


@pytest.mark.parametrize(("event", "level", "what"), [
    (("list", "secrets"), "high", "reads all secrets of every namespace"),
    (("list", "secrets", "build"), "high", "reads all secrets in build"),
    (("get", "secrets", "build", "db"), "medium", "reads secrets build/db"),
    (("create", "secrets", "build", "db"), "medium", "create secrets build/db"),
    (("get", "pods/exec", "shop", "web"), "high", "opens pods/exec shop/web"),
    (("create", "pods/attach", "shop", "web"), "high", "opens pods/attach shop/web"),
    (("create", "pods/portforward", "shop", "web"), "medium", "opens pods/portforward shop/web"),
    (("get", "services/proxy", "shop", "web"), "medium", "opens services/proxy shop/web"),
    (("get", "nodes/proxy", "", "n1"), "high", "opens nodes/proxy n1"),
    (("patch", "pods/ephemeralcontainers", "shop", "web"), "high", "patch pods/ephemeralcontainers shop/web"),
    (("create", "serviceaccounts/token", "shop", "web"), "high", "create serviceaccounts/token shop/web"),
    (("create", "pods", "shop"), "medium", "create pods shop"),
    (("create", "pods/binding", "shop", "web"), "medium", "create pods/binding shop/web"),
    (("create", "daemonsets.apps", "shop", "a"), "high", "create daemonsets.apps shop/a"),
    (("patch", "deployments.apps", "shop", "a"), "medium", "patch deployments.apps shop/a"),
    (("create", "clusterrolebindings.rbac.authorization.k8s.io", "", "a"), "high",
     "create clusterrolebindings.rbac.authorization.k8s.io a"),
    (("delete", "clusterpolicies.kyverno.io", "", "a"), "high", "delete clusterpolicies.kyverno.io a"),
    (("delete", "k8srequiredlabels.constraints.gatekeeper.sh", "", "a"), "high",
     "delete k8srequiredlabels.constraints.gatekeeper.sh a"),
    (("delete", "networkpolicies.networking.k8s.io", "shop", "a"), "medium",
     "delete networkpolicies.networking.k8s.io shop/a"),
    (("update", "certificatesigningrequests.certificates.k8s.io/approval", "", "a"), "high",
     "update certificatesigningrequests.certificates.k8s.io/approval a"),
    (("create", "certificatesigningrequests.certificates.k8s.io", "", "a"), "medium",
     "create certificatesigningrequests.certificates.k8s.io a"),
    (("delete", "events", "shop", "a"), "high", "delete events shop/a"),
    (("deletecollection", "events.events.k8s.io", "shop"), "high", "deletecollection events.events.k8s.io shop"),
    (("delete", "persistentvolumeclaims", "shop", "a"), "medium", "delete persistentvolumeclaims shop/a"),
    (("deletecollection", "configmaps", "shop"), "medium", "deletecollection configmaps shop"),
    (("patch", "namespaces", "shop", "shop"), "medium", "patch namespaces shop/shop"),
    (("patch", "configmaps", "kube-system", "coredns"), "high", "patch configmaps kube-system/coredns"),
    (("patch", "nodes", "", "n1"), "medium", "patch nodes n1"),
    (("create", "selfsubjectrulesreviews.authorization.k8s.io"), "medium",
     "create selfsubjectrulesreviews.authorization.k8s.io"),
])  # fmt: skip
def test_what_an_attacker_has_a_use_for(event: tuple[str, ...], level: str, what: str) -> None:
    assert news(USUAL, [ev(*event, day=20)]) == [(level, what)]
    # Not when it did so before, and a step lower when it was refused.
    assert news([*USUAL, ev(*event)], [ev(*event, day=20)]) == []
    lower = {"high": "medium", "medium": "low"}[level]
    r = said(USUAL, [ev(*event, day=20, code=403)])
    (new,) = r["findings"][0]["new"]
    assert new["severity"] == lower == r["findings"][0]["severity"] and new["why"].endswith(": refused")


@pytest.mark.parametrize("event", [
    ("list", "nodes"), ("get", "pods", "shop", "a"), ("patch", "configmaps", "shop", "a"),
    ("delete", "pods", "shop", "a"),
    ("patch", "deployments.apps/scale", "shop", "a"), ("patch", "pods/status", "shop", "a"),
    ("update", "certificatesigningrequests.certificates.k8s.io/status", "", "a"), ("get", ""),
    ("create", "subjectaccessreviews.authorization.k8s.io"), ("list", "clusterrolebindings.rbac.authorization.k8s.io"),
    ("create", "pods/eviction", "shop", "a"),
])  # fmt: skip
def test_what_is_only_counted(event: tuple[str, ...]) -> None:
    r = said(USUAL, [ev(*event, day=20), ev(*event, day=20)])
    assert r["verdict"] == "ok" and r["otherNew"] == {CI: 1}
    assert "also new, and of little use to an attacker: 1 thing by 1 account" in firstseen.text(r)
    assert said([*USUAL, ev(*event)], [ev(*event, day=20)])["otherNew"] == {}


def test_a_dry_run_changes_nothing() -> None:
    uri = {"requestURI": "/api/v1/namespaces/shop/pods?dryRun=All"}
    assert news(USUAL, [ev("create", "pods", "shop", day=20, **uri)]) == []
    # And one of the past is no reason to take the real thing for usual.
    assert news([*USUAL, ev("create", "pods", "shop", **uri)], [ev("create", "pods", "shop", day=20)])


def test_where_it_is_done_counts() -> None:
    own = [*USUAL, ev("list", "secrets", "build")]
    assert news(own, [ev("list", "secrets", day=20)]) == [("high", "reads all secrets of every namespace")]
    # In one more namespace it is a step lower, but for a part of the cluster.
    assert news(own, [ev("list", "secrets", "shop", day=20)]) == [("medium", "reads all secrets in shop")]
    for part in ("kube-system", "openshift-monitoring"):
        assert news(own, [ev("list", "secrets", part, day=20)]) == [("high", f"reads all secrets in {part}")]
    # Who read them all has read each.
    assert news(own, [ev("get", "secrets", "build", "db", day=20)]) == []
    for less in (("get", "secrets", "shop", "db"), ("watch", "secrets", "shop")):
        assert news([ev("list", "secrets")], [ev(*less, day=20)]) == []
    one = [*USUAL, ev("get", "secrets", "build", "db")]
    assert news(one, [ev("get", "secrets", "build", "db", day=20)]) == []
    assert news(one, [ev("get", "secrets", "build", "other", day=20)]) == [("low", "reads secrets build/other")]


def test_who_does_it_in_many_places_does_it_anywhere() -> None:
    wide = [*USUAL, *(ev("create", "pods", f"team-{c}") for c in "abcde")]
    assert news(wide, [ev("create", "pods", "team-f", day=20)]) == []
    assert news(wide[:-1], [ev("create", "pods", "team-f", day=20)]) == [("low", "create pods team-f")]
    assert news(wide, [ev("create", "pods", "kube-system", day=20)]) == [("medium", "create pods kube-system")]
    # Many Secrets of one namespace are one place.
    many = [*USUAL, *(ev("get", "secrets", "build", f"s-{c}") for c in "abcdefgh")]
    assert news(many, [ev("get", "secrets", "shop", "x", day=20)]) == [("low", "reads secrets shop/x")]
    more = [*USUAL, *(ev("get", "secrets", "build", f"s{chr(97 + i // 26)}{chr(97 + i % 26)}") for i in range(60))]
    assert news(more, [ev("get", "secrets", "build", "x", day=20)]) == []
    assert news(more, [ev("get", "secrets", "shop", "x", day=20)]) == [("low", "reads secrets shop/x")]


def test_a_controller_does_its_things_wherever_there_is_work() -> None:
    for who in ("system:serviceaccount:kube-system:replicaset-controller", "system:kube-controller-manager",
                "system:node:n1"):  # fmt: skip
        past = [*USUAL, ev("create", "pods", "shop", who=who)]
        assert news(past, [ev("create", "pods", "kube-system", who=who, day=20)]) == []
        assert news(past, [ev("create", "daemonsets.apps", "shop", who=who, day=20)])
    # What one node does another may, and a number at the end makes no other account.
    past = [*USUAL, ev("create", "serviceaccounts/token", "shop", "a", who="system:node:n1")]
    assert news(past, [ev("create", "serviceaccounts/token", "shop", "a", who="system:node:n2", day=20)]) == []
    who = "system:serviceaccount:pr-{}:test"
    past = [*USUAL, ev("create", "pods", "pr-1001", who=who.format(1001))]
    assert news(past, [ev("create", "pods", "pr-1002", who=who.format(1002), day=20)]) == []
    assert news(past, [ev("create", "pods", "pr-12", who=who.format(12), day=20)])


def test_what_was_refused_until_now() -> None:
    past = [*USUAL, ev("list", "secrets", code=403)]
    assert said(past, [ev("list", "secrets", day=20, code=403)])["verdict"] == "ok"
    r = said(past, [ev("list", "secrets", day=20)])
    assert r["findings"][0]["severity"] == "high"
    assert "always refused until now" in r["findings"][0]["new"][0]["why"]
    forbid = {"annotations": {"authorization.k8s.io/decision": "forbid"}}
    assert news(USUAL, [ev("list", "secrets", day=20, **forbid)])[0][0] == "medium"


def test_acting_as_somebody_else() -> None:
    boss = {"impersonatedUser": {"username": "admin", "groups": ["system:masters", "system:authenticated"]}}
    get = ("get", "configmaps", "build", "settings")
    assert news(USUAL, [ev(*get, day=20, **boss)]) == [("high", "acts as admin in system:masters")]
    assert news([*USUAL, ev(*get, **boss)], [ev(*get, day=20, **boss)]) == []
    assert news(USUAL, [ev(*get, day=20, code=403, **boss)]) == [("medium", "acts as admin in system:masters")]
    assert news(USUAL, [ev(*get, day=20, impersonatedUser={"username": "eve"})]) == [("medium", "acts as eve")]


@pytest.mark.parametrize(("agent", "by_hand"), [
    ("kubectl/v1.37.1 (linux/amd64)", True), ("curl/8.5.0", True), ("kubectl1.35/v1", True), ("oc/4.20", True),
    ("python-requests/2.32", True), ("Wget/1.21", True), ("app/2", False), ("kubectl-watcher/1", False), ("", False),
])  # fmt: skip
def test_the_token_of_an_application_in_a_tool_for_people(agent: str, by_hand: bool) -> None:
    one = ev("list", "pods", "build", day=20, userAgent=agent)
    assert news(USUAL, [one]) == ([("medium", f"comes with {firstseen._program(one)}")] if by_hand else [])
    assert news([*USUAL, ev("list", "pods", "build", userAgent=agent)], [one]) == []
    # A person may use what they like.
    past = [*USUAL, ev("list", "pods", "build", who="alice")]
    assert news(past, [{**one, "user": {"username": "alice"}}]) == []


def test_an_account_that_is_not_in_the_past() -> None:
    r = said(USUAL, [ev("get", "pods/exec", "shop", "a", who="eve", day=20)])
    assert r["findings"][0]["title"] == "eve: 1 thing that it never did before (it is not in the past)"
    assert said(USUAL, [ev("list", "pods", "shop", who="eve", day=20)])["verdict"] == "ok"
    assert said(USUAL, [{**ev("list", "secrets", day=20), "user": {}}])["findings"][0]["objects"] == ["nobody"]


# ------------------------------------------------------------------------------------------------- the answer


def test_what_is_accepted_is_what_was_shown() -> None:
    log = [ev("get", "pods/exec", "shop", "a", day=20), ev("list", "secrets", day=20)]
    r = said(USUAL, log)
    assert detections.exit_code(r) == 1 and [n["severity"] for n in r["findings"][0]["new"]] == ["high", "high"]
    key = (r["findings"][0]["acceptAs"],)
    assert said(USUAL, log, key)["verdict"] == "ok"
    for more in (ev("create", "pods", "shop", day=20), ev("get", "pods/exec", "other", "a", day=20)):
        r = said(USUAL, [*log, more], key)
        assert r["verdict"] == "at-risk" and "nothing here is accepted as" in str(r["notDetermined"])


def test_lines_of_one_request_are_one_time() -> None:
    one = ev("get", "pods/exec", "shop", "a", day=20)
    r = said(
        USUAL, [{**one, "stage": "RequestReceived", "responseStatus": None}, {**one, "stage": "ResponseStarted"}, one]
    )
    assert r["findings"][0]["new"][0]["times"] == 1 and r["findings"][0]["new"][0]["auditIDs"] == [one["auditID"]]
    # What was only asked for is not known to have been let in.
    early = {**ev("list", "secrets", day=20), "stage": "RequestReceived", "responseStatus": None}
    late = {**early, "stage": "ResponseComplete", "responseStatus": {"code": 403}}
    assert news(USUAL, [early, late]) == [("medium", "reads all secrets of every namespace")]
    assert news([*USUAL, early], [ev("list", "secrets", day=20)])


def test_what_cannot_be_judged() -> None:
    # A past that writes no reads down
    r = said(
        [ev("create", "configmaps", "build", "a")], [ev("list", "secrets", day=20), ev("get", "pods", "a", day=20)]
    )
    assert r["verdict"] == "not-determined" and "2 reads of the log not judged" in r["notDetermined"][0]["what"]
    # A log that is as old as the past
    r = said(
        [*USUAL, ev("list", "pods", "build", day=9)],
        [ev("list", "secrets", day=5), ev("list", "pods", "build", day=20)],
    )
    assert r["verdict"] == "not-determined" and "1 line of the log not judged" in r["notDetermined"][0]["what"]
    assert "holds no audit event" in str(said(USUAL, [])["notDetermined"])
    r = said([], [ev("list", "secrets", day=20)])
    assert r["verdict"] == "not-determined" and r["findings"] == [] and "the past holds no" in str(r["notDetermined"])
    # A log that writes none down, when the past does
    writes = [ev("update", "configmaps", "build", "a", day=20) for _ in range(100)]
    assert "holds no read of anybody" in str(said(USUAL, writes)["notDetermined"])
    assert said(USUAL, writes[:99])["verdict"] == "ok"
    assert "no read of anybody" not in str(said(USUAL, [*writes, ev("list", "secrets", day=20)])["notDetermined"])
    admin = {"category": "kube-audit-admin", "properties": {"log": json.dumps(writes[0])}}
    assert "leaves out every get and list" in str(said(USUAL, [admin])["notDetermined"])
    page = {"events": [{"message": json.dumps(writes[0])}], "nextToken": "more"}
    assert "one page of a longer answer" in str(said(USUAL, [page])["notDetermined"])
    r, _ = firstseen.report(firstseen.learn(map(json.dumps, USUAL)), [json.dumps(writes[0]), "no json"])
    assert "1 line of the log cannot be read" in str(r["notDetermined"])
    no_time = {**ev("list", "secrets", day=20), "requestReceivedTimestamp": None, "stageTimestamp": None}
    assert said(USUAL, [no_time])["verdict"] == "at-risk"


def test_strange_values_are_no_crash() -> None:
    for value in (None, [], {}, "x", 5, [[None]], {"a": []}):
        for key in ("user", "objectRef", "responseStatus", "impersonatedUser", "sourceIPs", "userAgent", "annotations",
                    "requestURI", "stage"):  # fmt: skip
            odd = {**ev("list", "secrets", day=20), key: value}
            firstseen.text(said([*USUAL, odd], [odd]))
    dirty = ev("get", "pods/exec", "shop", "a\x1b[2J", who="eve\x1b[2J", day=20)
    assert "\x1b" not in firstseen.text(said(USUAL, [dirty]))


# ------------------------------------------------------------------------------------------------- keeping the past


def test_what_was_saved_says_the_same() -> None:
    _, tapes = detections.recordings()
    past = firstseen.learn(json.dumps(x) for t in tapes if not t.attack for x in t.lines)
    again = firstseen.learn(firstseen.save(past).splitlines(keepends=True))
    assert again == past
    assert firstseen.save(again) == firstseen.save(past)
    for t in tapes:
        lines = [json.dumps(x) for x in t.lines]
        one, _ = firstseen.report(firstseen.learn(firstseen.save(past).splitlines()), lines)
        two, _ = firstseen.report(firstseen.learn(firstseen.save(past).splitlines()), lines)
        assert one == two
    for bad in (
        '{"kube-noob first-seen": 2}',
        '{"kube-noob first-seen": 1}',
        firstseen.save(past).splitlines()[0] + "\n{}",
    ):
        with pytest.raises(ConfigError, match="cannot be read"):
            firstseen.learn(bad.splitlines())


def test_a_day_after_the_other() -> None:
    past = firstseen.learn(map(json.dumps, USUAL))
    day = [ev("get", "pods/exec", "shop", "a", day=2), ev("list", "nodes", day=2), ev("list", "pods", "build", day=2)]
    r, past = firstseen.report(past, map(json.dumps, day))
    assert len(r["findings"]) == 1 and r["otherNew"] == {CI: 1}
    # What is open is told again the day after, and what is of little use is known by then.
    r, past = firstseen.report(
        past, map(json.dumps, [{**x, "requestReceivedTimestamp": "2026-12-03T10:00:00Z"} for x in day])
    )
    assert len(r["findings"]) == 1 and r["otherNew"] == {}
    key = (r["findings"][0]["acceptAs"],)
    r, past = firstseen.report(
        past, map(json.dumps, [{**x, "requestReceivedTimestamp": "2026-12-04T10:00:00Z"} for x in day]), key
    )
    assert r["verdict"] == "ok" and past.lines == len(USUAL) + 9
    r, _ = firstseen.report(
        past, map(json.dumps, [{**x, "requestReceivedTimestamp": "2026-12-05T10:00:00Z"} for x in day])
    )
    assert r["verdict"] == "ok" and r["findings"] == []


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    line = ["posture", "first-seen"]
    old, new, kept = tmp_path / "old.log", tmp_path / "new.log", tmp_path / "past.json"
    old.write_text("\n".join(map(json.dumps, USUAL)))
    new.write_text("\n".join(json.dumps(ev("get", "pods/exec", "shop", "a", day=20)) for _ in range(2)))
    assert cli.main([*line, "--past", str(old), "--save", str(kept)]) == 0
    assert "what 1 account did in 2 lines" in capsys.readouterr().out and kept.stat().st_mode & 0o777 == 0o600
    assert cli.main([*line, "--past", str(kept), "--log", str(new), "--save", str(kept)]) == 1
    out = capsys.readouterr().out
    assert "opens pods/exec shop/a, 2 times: runs a command in a container" in out
    assert "less than a week" in out
    both = tmp_path / "both.log"
    both.write_text(old.read_text() + "\n" + new.read_text())
    assert cli.main(["--format", "json", *line, "--log", str(both), "--since", "2026-12-10T00:00:00Z"]) == 1
    r = json.loads(capsys.readouterr().out)
    assert r["past"]["events"] == 2 and r["log"]["events"] == 2 and r["notDetermined"] == []
    assert cli.main([*line, "--past", str(old), "--log", str(both), "--since", "2026-12-10T00:00:00Z"]) == 1
    assert "2 lines of the log not judged" in capsys.readouterr().out
    empty = tmp_path / "empty.log"
    empty.write_text("")
    for wrong in ([], ["--log", str(new)], ["--past", str(old)], ["--log", "-", "--since", "2026-12-10T00:00:00Z"],
                  ["--log", str(new), "--since", "soon"], ["--past", str(old), "--save", str(old)],
                  ["--past", str(empty), "--save", str(kept)]):  # fmt: skip
        assert cli.main([*line, *wrong]) == 2, wrong
        capsys.readouterr()

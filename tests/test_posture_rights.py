"""`posture rights` (G683): what an account may do is held against what it did, and the smaller role has to be enough.

scripts/smallest_rights_kind_test.py applies the roles on a real cluster and lets everything work again."""

from __future__ import annotations

import itertools
import json
import random
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli, detections, rights, smallest
from kube_noob.errors import ConfigError
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
RBAC = "rbac.authorization.k8s.io"
_count = itertools.count(1)
KUBELET = "system:node:n1"


def at(minute: int) -> str:
    return f"2026-12-26T10:{minute:02}:00Z"


def ev(verb: str, kind: str, ns: str = "", name: str = "", who: str = "app", code: int = 200, minute: int = 5,
       **more: Any) -> Obj:  # fmt: skip
    kind, _, sub = kind.partition("/")
    resource, _, group = kind.partition(".")
    ref = {"resource": resource, "apiGroup": group, "subresource": sub, "namespace": ns, "name": name}
    user = who if ":" in who or who == "alice" else f"system:serviceaccount:work:{who}"
    return {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Request", "auditID": f"id-{next(_count)}",
            "stage": "ResponseComplete", "requestURI": "/api", "verb": verb, "user": {"username": user},
            "sourceIPs": ["10.0.0.1"], "responseStatus": {"code": code},
            "objectRef": {k: v for k, v in ref.items() if v}, "requestReceivedTimestamp": at(minute),
            "stageTimestamp": at(minute), **more}  # fmt: skip


def rule(resources: str, verbs: str, group: str = "", names: str = "") -> Obj:
    return {"apiGroups": [group], "resources": resources.split(), "verbs": verbs.split(),
            **({"resourceNames": names.split()} if names else {})}  # fmt: skip


def held(rules: list[Obj], ns: str = "", name: str = "app", *others: str, **meta: Any) -> list[Obj]:
    """A role, and the binding that gives it to an account of the namespace work."""
    kind, where = ("Role" if ns else "ClusterRole"), ({"namespace": ns} if ns else {})
    subjects = [{"kind": "ServiceAccount", "name": x, "namespace": "work"} for x in (name, *others)]
    return [{"apiVersion": f"{RBAC}/v1", "kind": kind, "metadata": {"name": f"{name}-role", **where}, "rules": rules},
            {"apiVersion": f"{RBAC}/v1", "kind": f"{kind}Binding", "metadata": {"name": name, **where, **meta},
             "roleRef": {"apiGroup": RBAC, "kind": kind, "name": f"{name}-role"}, "subjects": subjects}]  # fmt: skip


#: One of each kind, so that an export looks whole
NONE = [*held([], "x", "nobody"), *held([], "", "nobody")]


def told(log: list[Obj], objects: list[Obj], accepted: tuple[str, ...] = (), whole: bool = True, days: float = 0,
         only: tuple[str, ...] = ()) -> Obj:  # fmt: skip
    log = [ev("list", "pods", who="alice", minute=0), *log, ev("list", "pods", who="alice", minute=59)]
    t = smallest.read_log(map(json.dumps, log))
    files = [("export.yaml", load_documents(yaml.safe_dump_all([*NONE, *objects])))]
    return smallest.report(files, t, smallest.wanted(only), days, whole, accepted)


def new(r: Obj, account: str = "work/app") -> list[tuple[str, str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]]:
    """The rules that are left: (namespace, group, resources or paths, verbs, names)."""
    row = next(x for x in r["accounts"] if x["account"] == account)
    return [(o["metadata"].get("namespace", ""), (x.get("apiGroups") or [""])[0],
             tuple(x.get("resources") or x["nonResourceURLs"]), tuple(x["verbs"]), tuple(x.get("resourceNames", ())))
            for o in row["objects"] if "rules" in o for x in o["rules"]]  # fmt: skip


# --------------------------------------------------------------------------------------------- what is left of a role


def test_what_it_did_is_what_is_left() -> None:
    objects = held([rule("pods configmaps secrets", "get list create delete"), rule("*", "*", "apps")], "work")
    log = [ev("get", "configmaps", "work", "a"), ev("get", "configmaps", "work", "b"),
           ev("create", "pods", "work", "p"), ev("patch", "deployments.apps", "work", "web")]  # fmt: skip
    r = told(log, objects)
    assert new(r) == [("work", "", ("pods",), ("create",), ()), ("work", "", ("configmaps",), ("get",), ()),
                      ("work", "apps", ("deployments",), ("patch",), ())]  # fmt: skip
    assert r["verdict"] == "at-risk" and detections.exit_code(r) == 1
    f = r["findings"][0]
    assert f["title"] == "work/app holds a wildcard and used 3 rights" and f["severity"] == "medium"
    assert "read every Secret" in f["why"] and f["steps"] == ["kubectl delete rolebinding app -n work"]
    row = r["accounts"][0]
    assert {n["why"] for n in row["needs"] if n["resource"] == "configmaps"} == {"2 requests"}
    assert {"namespace": "work", "verb": "get", "apiGroup": "", "resource": "secrets", "name": ""} in row["unused"]
    assert told(log, objects, (f["acceptAs"],))["verdict"] == "ok"


def test_the_space_and_the_names_of_a_rule_stay() -> None:
    objects = [*held([rule("pods", "list delete")]), *held([rule("secrets", "get delete", names="a b")], "work", "app")]
    objects[2]["metadata"]["name"] = objects[3]["roleRef"]["name"] = "second"
    log = [ev("list", "pods", "other"), ev("get", "secrets", "work", "a")]
    r = told(log, objects)
    assert new(r) == [("", "", ("pods",), ("list",), ()), ("work", "", ("secrets",), ("get",), ("a",))]
    # The narrower of two rules is enough, and the wide one goes.
    objects = [*held([rule("pods", "list")]), *held([rule("pods", "list")], "work", "app")]
    r = told([ev("list", "pods", "work")], objects)
    assert new(r) == [("work", "", ("pods",), ("list",), ())] and len(r["findings"]) == 1
    assert new(told([ev("list", "pods")], objects)) == [("", "", ("pods",), ("list",), ())]


def test_a_program_lists_and_then_watches() -> None:
    objects = held([rule("pods secrets", "list watch")])
    for verb in ("list", "watch"):
        assert new(told([ev(verb, "pods")], objects)) == [("", "", ("pods",), ("list", "watch"), ())]
    # What it does not hold is not given to it.
    assert new(told([ev("list", "pods")], held([rule("pods secrets", "list")]))) == [("", "", ("pods",), ("list",), ())]


def test_what_no_request_shows_is_kept_or_added() -> None:
    every = "get list watch create update patch delete"
    objects = held([
        rule("configmaps pods/exec secrets", every), rule("replicasets/finalizers", "update", "apps"),
        rule("securitycontextconstraints", "use", "security.openshift.io", "nonroot-v2")], "work")  # fmt: skip

    def rows(*log: Obj) -> set[tuple[str, tuple[str, ...]]]:
        return {(x, verbs) for _, _, resources, verbs, _ in new(told(list(log), objects)) for x in resources}

    kept = {("replicasets/finalizers", ("update",)), ("securitycontextconstraints", ("use",))}
    assert rows(ev("patch", "configmaps", "work", "x")) == {("configmaps", ("patch",)), *kept}
    # One that made something new was also asked for create.
    assert rows(ev("patch", "configmaps", "work", "x", code=201)) == {("configmaps", ("create", "patch")), *kept}
    assert rows(ev("update", "configmaps", "work", "x", code=201)) == {("configmaps", ("create", "update")), *kept}
    assert rows(ev("get", "pods/exec", "work", "p", code=101)) == {("pods/exec", ("get", "create")), *kept}
    why = {n["why"] for n in told([ev("list", "secrets")], objects)["accounts"][0]["needs"]}
    assert any("no request shows whether it needs use" in w for w in why) and any(
        "owners are guarded" in w for w in why
    )


def test_an_owner_that_may_not_go_first() -> None:
    owner = {"apiVersion": "example.com/v1", "kind": "Shop", "name": "s", "blockOwnerDeletion": True}
    made = {"kind": "ConfigMap", "metadata": {"name": "x", "ownerReferences": [owner]}}
    log = [ev("create", "configmaps", "work", "x", code=201, requestObject=made)]
    r = told(log, held([rule("*", "*"), rule("*", "*", "example.com")], "work"))
    assert ("work", "example.com", ("shops/finalizers",), ("update",), ()) in new(r)
    owner["blockOwnerDeletion"] = False
    assert "finalizers" not in str(new(told(log, held([rule("*", "*"), rule("*", "*", "example.com")], "work"))))


def test_acting_as_somebody_else() -> None:
    objects = held([rule("users groups serviceaccounts", "impersonate"), rule("uids userextras/a userextras/b",
                    "impersonate", "authentication.k8s.io"), rule("secrets", "get")])  # fmt: skip
    who = {"username": "alice", "groups": ["dev", "system:authenticated"], "uid": "7", "extra": {"A": ["x"]}}
    r = told([ev("get", "secrets", "work", "s", impersonatedUser=who)], objects)
    # The request itself is alice's, and so is its right.
    assert new(r) == [("", "", ("groups", "users"), ("impersonate",), ()),
                      ("", "authentication.k8s.io", ("uids", "userextras/a"), ("impersonate",), ())]  # fmt: skip
    r = told(
        [ev("get", "pods", "work", "s", impersonatedUser={"username": "system:serviceaccount:work:other"})], objects
    )
    assert new(r) == [("", "", ("serviceaccounts",), ("impersonate",), ())]
    r = told([ev("get", "pods", "work", "s", code=403, impersonatedUser=who)], objects)
    assert new(r) == []


SAR = "subjectaccessreviews.authorization.k8s.io"


def review(who: str, level: str = "Request", allowed: bool | None = None, **spec: Any) -> Obj:
    spec = {"user": f"system:serviceaccount:work:{who}", **spec}
    body = {"requestObject": {"kind": "SubjectAccessReview", "spec": spec}} if level != "Metadata" else {}
    answer = {} if allowed is None else {"responseObject": {"status": {"allowed": allowed}}}
    return ev("create", SAR, who=KUBELET, code=201, level=level, **body, **answer)


def test_what_a_kubelet_asks_about() -> None:
    """Prometheus reads the metrics of the kubelets, and no request of it for that is in the log."""
    objects = held([rule("nodes/metrics nodes/proxy pods secrets", "get list"),
                    {"nonResourceURLs": ["/metrics", "/logs"], "verbs": ["get"]}])  # fmt: skip
    asks = {"resourceAttributes": {"verb": "get", "resource": "nodes", "subresource": "metrics", "name": "n1"}}
    path = {"nonResourceAttributes": {"verb": "get", "path": "/metrics"}}
    log = [ev("list", "pods"), review("app", **asks), review("app", **path)]
    r = told(log, objects)
    assert new(r) == [("", "", ("nodes/metrics",), ("get",), ()), ("", "", ("pods",), ("list",), ()),
                      ("", "", ("/metrics",), ("get",), ())]  # fmt: skip
    assert any(n["why"] == "a kubelet asked the API server about it" for n in r["accounts"][0]["needs"])
    # An answer of no is no use, and a review of somebody else says nothing of this one.
    log = [ev("list", "pods"), review("app", allowed=False, **asks), review("other", **asks)]
    assert new(told(log, objects)) == [("", "", ("pods",), ("list",), ())]
    # A log without the bodies does not say whom it was about.
    r = told([ev("list", "pods"), review("app", "Metadata")], objects)
    assert ("", "", ("nodes/metrics", "nodes/proxy"), ("get", "list"), ()) in new(r)
    assert ("", "", ("/logs", "/metrics"), ("get",), ()) in new(r)
    assert "the kubelets asked the API server" in str(r["accounts"][0]["notes"])


def test_who_gives_rights_keeps_his_own() -> None:
    objects = held([rule("secrets", "get"), rule("rolebindings roles", "create get", RBAC)], "work")
    r = told([ev("create", f"rolebindings.{RBAC}", "work", "b", code=201)], objects)
    assert r["findings"] == [] and "lets nobody give a right that he does not hold" in str(r["notDetermined"])
    assert smallest.written(r) == {}
    assert told([ev("get", f"rolebindings.{RBAC}", "work", "b")], objects)["findings"]


# ------------------------------------------------------------------------------------------------- whether it is enough


def test_what_the_log_cannot_say() -> None:
    objects = held([rule("pods secrets", "get list")], "work")
    log = [ev("list", "pods", "work")]
    assert told(log, objects)["findings"]
    r = told(log, objects, days=7)
    assert r["findings"] == [] and "covers 0.0 days without an hour missing, and --days asks for 7" in str(r)
    r = told(log, objects, whole=False)
    assert r["findings"] == [] and "say so with --every-api-server" in str(r["notDetermined"])
    assert "holds no request of it" in str(told([], objects)["notDetermined"])
    # An account that is gone from the files, or a role that is
    assert "ClusterRole app-role is not in the files" in str(told([ev("list", "pods")], held([])[1:] + objects))
    r = told([ev("list", "nodes")], objects)
    assert "the files do not allow all that it did, such as list nodes" in str(r["notDetermined"])
    assert "no ClusterRoleBinding" in str(smallest.report([("x", load_documents(yaml.safe_dump_all(objects)))],
                                                          smallest.Trail(), set()))  # fmt: skip
    whole = [ev("get", "pods", "work", "p"), ev("list", "pods", "work"), ev("get", "secrets", "work", "s"),
             ev("list", "secrets", "work")]  # fmt: skip
    r = told(whole, objects)
    assert (
        r["verdict"] == "ok" and r["accounts"][0]["state"] == "small" and "used all that they hold" in smallest.text(r)
    )


def pod(name: str, start: int | None, owner: Obj | None = None) -> Obj:
    status = {"phase": "Running", "startTime": at(start), "containerStatuses": [
        {"name": "c", "state": {"running": {"startedAt": at(start)}}}]} if start is not None else {}  # fmt: skip
    token = {"projected": {"sources": [{"serviceAccountToken": {"path": "token", "expirationSeconds": 3607}}]}}
    mount = {"name": "kube-api-access-x", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "work", "uid": name, **(
        {"ownerReferences": [owner]} if owner else {})}, "status": status, "spec": {
            "serviceAccountName": "app", "nodeName": "n1", "volumes": [{"name": "kube-api-access-x", **token}],
            "containers": [{"name": "c", "image": "x", "volumeMounts": [mount]}]}}  # fmt: skip


def test_a_workload_has_to_start_in_the_log() -> None:
    objects = held([rule("pods secrets", "get list")], "work")
    log = [ev("list", "pods", "work")]
    r = told(log, [*objects, pod("web-0", 3)])
    assert r["findings"] and "Nothing in the files runs as it" not in str(r)
    old = pod("web-0", 3)
    old["status"]["startTime"] = "2026-12-01T10:00:00Z"
    r = told(log, [*objects, old])
    assert r["findings"] == [] and "Pod/work/web-0 did not start while the log was written" in str(r["notDetermined"])
    assert "Nothing in the files runs as it" in str(told(log, objects)["accounts"])
    # One pod of a workload that started is enough, and a CronJob has to have run.
    assert told(log, [*objects, pod("web-0", 3), old | {"metadata": {**old["metadata"]}}])["accounts"]
    template = {"spec": {"serviceAccountName": "app", "containers": [{"name": "c", "image": "x"}]}}
    cron = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "monthly", "namespace": "work"},
            "spec": {"schedule": "0 0 1 * *", "jobTemplate": {"spec": {"template": template}}}}  # fmt: skip
    r = told(log, [*objects, cron])
    assert r["findings"] == [] and "CronJob/work/monthly did not run while the log was written" in str(
        r["notDetermined"]
    )
    assert told(log, [*objects, {**cron, "status": {"lastScheduleTime": at(5)}}])["findings"]


def test_the_platform_is_left_alone_until_it_is_named() -> None:
    objects = held([rule("pods secrets", "get list")])
    for o in objects[1]["subjects"]:
        o["namespace"] = "kube-system"
    log = [ev("list", "pods", who="system:serviceaccount:kube-system:app")]
    r = told(log, objects)
    assert r["accounts"] == [] and r["left"] == ["kube-system/app"] and "Name one with --for" in smallest.text(r)
    assert told(log, objects, only=("kube-system/app",))["findings"]
    assert "no binding in the files names it" in str(told(log, objects, only=("work/none",))["notDetermined"])
    for wrong in ("app", "/app", "work/", "a/b/c"):
        with pytest.raises(ConfigError):
            smallest.wanted([wrong])


def test_rights_of_a_group_stay() -> None:
    group = held([rule("configmaps", "get")])
    group[1]["metadata"]["name"] = group[0]["metadata"]["name"] = group[1]["roleRef"]["name"] = "everybody"
    group[1]["subjects"] = [{"kind": "Group", "name": "system:serviceaccounts", "apiGroup": RBAC}]
    r = told([ev("get", "configmaps", "work", "a")], [*group, *held([rule("configmaps secrets", "get")])])
    assert new(r) == [] and r["findings"] and "by a group stay" in str(r["accounts"][0]["notes"])
    assert smallest.written(r)["2-take-away.sh"].count("kubectl") == 1


# ----------------------------------------------------------------------------------------------------------- the files


def test_the_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    objects = [*held([rule("pods secrets", "get list")], "work", "app", "second", "third"),
               *held([rule("nodes secrets", "list")], "", "app", labels={"olm.owner": "shop.v1"})]  # fmt: skip
    export, log, out = tmp_path / "e.yaml", tmp_path / "a.log", tmp_path / "out"
    export.write_text(yaml.safe_dump_all([*NONE, *objects]))
    seen = [ev("list", "pods", "work", who=x) for x in ("app", "second")]
    lines = [
        ev("list", "pods", who="alice", minute=0),
        *seen,
        ev("list", "nodes"),
        ev("list", "pods", minute=59, who="alice"),
    ]
    log.write_text("\n".join(map(json.dumps, lines)))
    line = ["posture", "rights", "-f", str(export), "--audit-log", str(log), "--days", "0", "--output-dir", str(out)]
    assert cli.main(line) == 5 and not out.exists()
    assert "--every-api-server" in capsys.readouterr().out
    assert cli.main([*line, "--every-api-server"]) == 1
    text = capsys.readouterr().out
    assert "ClusterRoleBinding app is written by the operator shop.v1, which puts it back" in text
    assert sorted(x.name for x in out.iterdir()) == ["1-new-rights.yaml", "2-take-away.sh", "3-way-back.yaml"]
    made = list(yaml.safe_load_all((out / "1-new-rights.yaml").read_text()))
    assert {(o["kind"], o["metadata"]["name"]) for o in made} == {
        (k, n) for n, kinds in (("work-app-used", ("Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding")),
                                ("work-second-used", ("Role", "RoleBinding"))) for k in kinds}  # fmt: skip
    # Two of three leave the binding, by one command and from the end.
    away = (out / "2-take-away.sh").read_text()
    assert away.count("kubectl patch rolebinding app -n work") == 1 and "kubectl delete clusterrolebinding app" in away
    patch = json.loads(away.split("-p '")[1].split("'\n")[0])
    assert [(p["op"], p["path"]) for p in patch] == [("test", "/subjects/1"), ("remove", "/subjects/1"),
                                                     ("test", "/subjects/0"), ("remove", "/subjects/0")]  # fmt: skip
    back = list(yaml.safe_load_all((out / "3-way-back.yaml").read_text()))
    assert sorted(len(o["subjects"]) for o in back) == [1, 3]
    assert cli.main([*line, "--every-api-server"]) == 2  # it writes over nothing
    for wrong in (["--days", "-1"], ["--for", "x"]):
        assert cli.main([*line, *wrong]) == 2
    capsys.readouterr()
    assert cli.main(["--format", "json", *line[:-2], "--every-api-server"]) == 1
    assert json.loads(capsys.readouterr().out)["written"] == []


def test_names_that_fit() -> None:
    long = [rights.Account("ServiceAccount", "a" * 60 + x, "n" * 40) for x in "bc"]
    names = {smallest._name(a) for a in long}
    assert len(names) == 2 and all(len(n) <= 63 for n in names)


def test_strange_values_are_no_crash() -> None:
    kinds = ("configmaps", "pods/exec", SAR, f"roles.{RBAC}")
    for value in (None, [], {}, "x", 5, [[None]], {"a": []}):
        for part in ("user", "objectRef", "responseStatus", "requestObject", "responseObject", "annotations",
                     "impersonatedUser", "requestURI"):  # fmt: skip
            log = [{**ev("create", k, "work", "a", code=201), part: value} for k in kinds]
            smallest.text(told(log, held([rule("*", "*")])))
    for who in ({"username": 5}, {"username": "a", "groups": 5, "extra": {"a": 5}}, {"username": "", "extra": [1]}):
        told([ev("get", "pods", "work", "a", impersonatedUser=who)], held([rule("*", "*")]))


def test_random_roles_are_always_enough() -> None:
    """Whatever it holds and did, all of it is allowed by what is left, and nothing is left that it did not hold."""
    groups, resources = ["", "apps"], ["pods", "pods/log", "secrets", "configmaps"]
    verbs = ["get", "list", "watch", "create", "patch"]
    for seed in range(300):
        rng = random.Random(seed)

        def some(held_: list[str], rng: random.Random = rng) -> list[str]:
            return ["*"] if rng.random() < 0.15 else rng.sample(held_, rng.randint(1, len(held_)))

        objects = []
        for i in range(rng.randint(1, 4)):
            ns = rng.choice(["", "work", "other"])
            rules = [
                {
                    "apiGroups": some(groups),
                    "resources": some(resources),
                    "verbs": some(verbs),
                    **({"resourceNames": ["a", "b"]} if rng.random() < 0.3 else {}),
                }
                for _ in range(rng.randint(1, 3))
            ]
            objects += held(rules, ns, "app")
            for o in objects[-2:]:
                o["metadata"]["name"] = f"r{i}"
            objects[-1]["roleRef"]["name"] = f"r{i}"
        before = [r for o in objects if "rules" in o for r in rights._rules(o, o["metadata"].get("namespace", ""))]
        log, did = [], []
        for _ in range(rng.randint(1, 12)):
            verb, name = rng.choice(verbs), rng.choice(["", "a", "c"])
            a = rights.Atom(rng.choice(["", "work", "other"]), verb, rng.choice(groups), rng.choice(resources),
                            "" if verb == "create" else name)  # fmt: skip
            if any(r.covers(a) for r in before):
                did.append(a)
                resource, _, sub = a.resource.partition("/")
                kind = resource + (f".{a.group}" if a.group else "") + (f"/{sub}" if sub else "")
                log.append(ev(a.verb, kind, a.space, a.name))
        r = told(log, objects)
        row = r["accounts"][0]
        after = [
            x for o in row["objects"] if "rules" in o for x in rights._rules(o, o["metadata"].get("namespace", ""))
        ]
        assert all(any(x.covers(a) for x in after) for a in did), seed
        assert "the files do not allow" not in str(row["waits"]), seed
        for x in after:
            for a in x.atoms():
                assert any(b.covers(a) for b in before), (seed, a)

"""`posture rights` (G683): what an account may do is held against what it did, and the smaller role has to be enough.

scripts/smallest_rights_kind_test.py applies the roles on a real cluster and lets everything work again."""

from __future__ import annotations

import itertools
import json
import random
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli, detections, rights, smallest
from kube_noob.errors import ConfigError
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
RBAC = "rbac.authorization.k8s.io"
SAR = "subjectaccessreviews.authorization.k8s.io"
METRICS = {"resourceAttributes": {"verb": "get", "resource": "nodes", "subresource": "metrics", "name": "n1"}}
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


#: What Kubernetes' own controllers do all the time: they watch every kind there is.
KINDS = ["pods", "secrets", "configmaps", "nodes", "events", "deployments.apps", "leases.coordination.k8s.io",
         "services", "shops.example.com"]  # fmt: skip
USUAL = [ev("watch", k, who="system:kube-controller-manager") for k in KINDS]
USUAL += [ev("create", "events", "x", "e", who=KUBELET, code=201),
          ev("update", "leases.coordination.k8s.io", "x", "l", who=KUBELET)]  # fmt: skip


def made(log: list[Obj], objects: list[Obj], accepted: tuple[str, ...] = (), whole: bool = True, days: float = 0,
         only: tuple[str, ...] = (), narrow: bool = False,
         usual: bool = True) -> tuple[Obj, dict[str, str]]:  # fmt: skip
    """What is said of a log and an export, and the files."""
    ordinary = [*USUAL, review("else", **METRICS), path("/healthz")] if usual else []
    log = [ev("list", "pods", who="alice", minute=0), *ordinary, *log, ev("list", "pods", who="alice", minute=59)]
    t = smallest.read_log(map(json.dumps, log))
    running = [] if any(o["kind"] == "Pod" for o in objects) else [pod("other-0", 3, "other")]
    files = [("export.yaml", load_documents(yaml.safe_dump_all([*NONE, *running, *objects])))]
    return smallest.report(files, t, smallest.wanted(only), days, whole, accepted, narrow)


def told(log: list[Obj], objects: list[Obj], accepted: tuple[str, ...] = (), **more: Any) -> Obj:
    return made(log, objects, accepted, **more)[0]


def path(uri: str, who: str = "alice") -> Obj:
    return {**ev("get", "", who=who), "requestURI": uri, "objectRef": None}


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
    assert "read every Secret" in f["why"] and f["steps"][0].endswith("&& kubectl delete rolebinding/app -n work")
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
    route = ev("list", "routes.route.openshift.io", who="alice")
    log = [ev("create", "configmaps", "work", "x", code=201, requestObject=made), route]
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
    # The API server writes down whom it acted as when it was allowed to, whatever that one was refused.
    r = told([ev("get", "pods", "work", "s", code=403, impersonatedUser=who)], objects)
    assert ("", "", ("groups", "users"), ("impersonate",), ()) in new(r)
    # A group that everybody is in counts where the role names it: the API server adds it by itself.
    only = {"username": "alice", "groups": ["system:authenticated"]}
    r = told([ev("get", "secrets", "work", "s", impersonatedUser=only)], objects)
    assert "if it sends that group, it needs the right to act as groups" in str(r["accounts"][0]["notes"])
    named = held([rule("groups", "impersonate", names="dev system:authenticated other")])
    assert new(told([ev("get", "secrets", "work", "s", impersonatedUser=who)], named)) == [
        ("", "", ("groups",), ("impersonate",), ("dev", "system:authenticated"))]  # fmt: skip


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
    r, files = made([ev("create", f"rolebindings.{RBAC}", "work", "b", code=201)], objects)
    assert r["findings"] == [] and "lets nobody give a right that he does not hold" in str(r["notDetermined"])
    assert files == {}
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
    whole = [ev("get", "pods", "work", "p"), ev("list", "pods", "work"), ev("get", "secrets", "work", "s"),
             ev("list", "secrets", "work")]  # fmt: skip
    r = told(whole, objects)
    assert (
        r["verdict"] == "ok"
        and r["accounts"][0]["state"] == "small"
        and "nothing to take away from: work/app" in smallest.text(r)
    )


def pod(name: str, start: int | None, account: str = "app", owner: Obj | None = None) -> Obj:
    status = {"phase": "Running", "startTime": at(start), "containerStatuses": [
        {"name": "c", "state": {"running": {"startedAt": at(start)}}}]} if start is not None else {}  # fmt: skip
    token = {"projected": {"sources": [{"serviceAccountToken": {"path": "token", "expirationSeconds": 3607}}]}}
    mount = {"name": "kube-api-access-x", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "work", "uid": name, **(
        {"ownerReferences": [owner]} if owner else {})}, "status": status, "spec": {
            "serviceAccountName": account, "nodeName": "n1", "volumes": [{"name": "kube-api-access-x", **token}],
            "containers": [{"name": "c", "image": "x", "volumeMounts": [mount]}]}}  # fmt: skip


def test_a_workload_has_to_start_in_the_log() -> None:
    objects = held([rule("pods secrets", "get list")], "work")
    log = [ev("list", "pods", "work")]
    r = told(log, [*objects, pod("web-0", 3)])
    assert r["findings"] and "Nothing in the files runs as it" not in str(r)
    old = pod("web-0", 3)
    old["status"]["startTime"] = "2026-12-01T10:00:00Z"
    r = told(log, [*objects, old])
    assert r["findings"] == [] and "Pod/work/web-0: no start of it is in the log" in str(r["notDetermined"])
    assert "Nothing in the files runs as it" in str(told(log, objects)["accounts"])
    # One pod of a workload that started is enough, and a CronJob has to have run.
    assert told(log, [*objects, pod("web-0", 3), old | {"metadata": {**old["metadata"]}}])["accounts"]
    template = {"spec": {"serviceAccountName": "app", "containers": [{"name": "c", "image": "x"}]}}
    cron = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "monthly", "namespace": "work"},
            "spec": {"schedule": "0 0 1 * *", "jobTemplate": {"spec": {"template": template}}}}  # fmt: skip
    r = told(log, [*objects, cron])
    assert r["findings"] == [] and "CronJob/work/monthly: no run of it is in the log" in str(r["notDetermined"])
    assert told(log, [*objects, {**cron, "status": {"lastScheduleTime": at(5)}}])["findings"]


def test_the_platform_is_left_alone_until_it_is_named() -> None:
    objects = held([rule("pods secrets", "get list")])
    for o in objects[1]["subjects"]:
        o["namespace"] = "kube-system"
    log = [ev("list", "pods", who="system:serviceaccount:kube-system:app")]
    r = told(log, objects)
    assert r["accounts"] == [] and r["left"] == ["kube-system/app"] and "Name one with --for" in smallest.text(r)
    assert told(log, objects, only=("kube-system/app",))["findings"]
    assert "no binding in the files gives it a right" in str(told(log, objects, only=("work/none",))["notDetermined"])
    for wrong in ("app", "/app", "work/", "a/b/c"):
        with pytest.raises(ConfigError):
            smallest.wanted([wrong])


def test_rights_of_a_group_stay() -> None:
    group = held([rule("configmaps", "get")])
    group[1]["metadata"]["name"] = group[0]["metadata"]["name"] = group[1]["roleRef"]["name"] = "everybody"
    group[1]["subjects"] = [{"kind": "Group", "name": "system:serviceaccounts", "apiGroup": RBAC}]
    r, files = made([ev("get", "configmaps", "work", "a")], [*group, *held([rule("configmaps secrets", "get")])])
    assert new(r) == [] and r["findings"] and "by a group stay" in str(r["accounts"][0]["notes"])
    assert files["2-take-away.sh"].count("kubectl delete") == 1 and "kubectl get -f" not in files["2-take-away.sh"]


# ----------------------------------------------------------------------------------------------------------- the files


def test_the_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    objects = [*held([rule("pods secrets", "get list")], "work", "app", "second", "third"),
               *held([rule("nodes secrets", "list")], "", "app", labels={"olm.owner": "shop.v1"}), pod("app-0", 3),
               pod("second-0", 3, "second")]  # fmt: skip
    export, log, out = tmp_path / "e.yaml", tmp_path / "a.log", tmp_path / "out"
    export.write_text(yaml.safe_dump_all([*NONE, *objects]))
    seen = [ev("list", "pods", "work", who=x) for x in ("app", "second")]
    lines = [ev("list", "pods", who="alice", minute=0), *USUAL, review("else", **METRICS), *seen, ev("list", "nodes")]
    lines.append(ev("list", "pods", minute=59, who="alice"))
    log.write_text("\n".join(map(json.dumps, lines)))
    line = ["posture", "rights", "-f", str(export), "--audit-log", str(log), "--days", "0", "--output-dir", str(out)]
    assert cli.main(line) == 5 and not out.exists()
    assert "--every-api-server" in capsys.readouterr().out
    assert cli.main([*line, "--every-api-server"]) == 1
    text = capsys.readouterr().out
    assert "ClusterRoleBinding app is written by the operator shop.v1, which puts it back" in text
    assert f"written into {out}: 1-new-rights.yaml, 2-take-away.sh, 3-way-back.yaml" in text
    assert sorted(x.name for x in out.iterdir()) == ["1-new-rights.yaml", "2-take-away.sh", "3-way-back.yaml"]
    new_ = list(yaml.safe_load_all((out / "1-new-rights.yaml").read_text()))
    kinds = ("Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding")
    assert sorted((o["metadata"]["name"].partition("-used-")[0], o["kind"]) for o in new_) == sorted(
        [*(("app", k) for k in kinds), ("second", "Role"), ("second", "RoleBinding")])  # fmt: skip
    # Two of three leave the binding, by one command and from the end.
    away = (out / "2-take-away.sh").read_text()
    assert away.count("kubectl patch rolebinding/app -n work") == 1 and "kubectl delete clusterrolebinding/app" in away
    patch = json.loads(away.split("kubectl patch rolebinding/app")[1].split("-p '")[1].split("'")[0])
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


FAKE = """#!/bin/sh
printf '%s\\n' "$*" >> "$LOG"
case "$*" in *"$FAILS"*) exit 1;; esac
"""


def test_the_script(tmp_path: Path) -> None:
    """It asks for the new rights first, goes on after one that changed, and says so in the end."""
    names = ("--all", "a b", "$(touch x)", "plain")
    objects = [o for n in names for o in held([rule("secrets", "get")], "work")]
    for n, role, binding in zip(names, objects[::2], objects[1::2], strict=True):
        role["metadata"]["name"] = binding["metadata"]["name"] = binding["roleRef"]["name"] = n
    _, files = made([ev("list", "pods", "work")], [*objects, *held([rule("pods", "list")], "work", "app")])
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    fake = tmp_path / "bin" / "kubectl"
    fake.parent.mkdir()
    fake.write_text(FAKE)
    fake.chmod(0o755)

    def run(fails: str) -> tuple[int, list[str]]:
        log = tmp_path / "log"
        log.unlink(missing_ok=True)
        env = {"PATH": f"{fake.parent}:/usr/bin:/bin", "LOG": str(log), "FAILS": fails}
        done = subprocess.run(["/bin/sh", str(tmp_path / "2-take-away.sh")], env=env, cwd="/", check=False)
        return done.returncode, log.read_text().splitlines()

    code, lines = run("nothing-like-this")
    assert code == 0 and lines[0] == "get -f 1-new-rights.yaml" and not (tmp_path / "x").exists()
    assert {x for x in lines if x.startswith("delete")} == {f"delete rolebinding/{n} -n work" for n in (*names, "app")}
    assert run("get -f") == (1, ["get -f 1-new-rights.yaml"])
    code, lines = run("patch rolebinding/plain")
    assert code == 1 and "delete rolebinding/plain -n work" not in lines and len(lines) == 10


# ------------------------------------------------------------------------------------------ what a first version missed


def test_a_wildcard_is_used_whole_or_not() -> None:
    log = [ev("list", "pods", "work"), ev("get", "secrets", "work", "s")]
    for rules, ns in (
        ([rule("*", "*", "*")], "work"),
        ([rule("*", "*", "*")], ""),
        ([rule("pods secrets", "*")], "work"),
    ):
        r = told(log, held(rules, ns))
        assert r["verdict"] == "at-risk" and "rights-unused" in str(r["findings"]), (rules, ns)
    # A role that grew needs a new yes.
    small = told(log[:1], held([rule("pods", "*"), rule("nodes", "get")], "work"))["findings"][0]["acceptAs"]
    r = told(log, held([rule("*", "*", "*")], "work"), (small,))
    assert not r["findings"][0]["accepted"]


def test_a_second_run_takes_nothing_of_the_first() -> None:
    log = [ev("list", "pods", "work"), ev("get", "configmaps", "work", "a")]
    first, files = made(log, held([rule("*", "*")], "work"))
    mine = list(yaml.safe_load_all(files["1-new-rights.yaml"]))
    assert first["findings"] and told(log, mine)["verdict"] == "ok"
    # It needs less now, and the new role has another name than the one that goes.
    _, files = made(log[:1], mine)
    again = {o["metadata"]["name"] for o in yaml.safe_load_all(files["1-new-rights.yaml"])}
    assert (
        again.isdisjoint({o["metadata"]["name"] for o in mine})
        and mine[0]["metadata"]["name"] in files["2-take-away.sh"]
    )
    # Beside the old role that somebody left there, only that one goes.
    _, files = made(log, [*mine, *held([rule("secrets", "get")], "work")])
    assert mine[0]["metadata"]["name"] not in files["2-take-away.sh"] and "rolebinding/app " in files["2-take-away.sh"]


def test_what_the_audit_policy_leaves_out() -> None:
    objects = held([rule("events", "create patch"), rule("leases", "get update", "coordination.k8s.io"),
                    rule("pods secrets", "list")], "work")  # fmt: skip
    log = [ev("list", "pods", "work")]
    assert new(told(log, objects)) == [("work", "", ("pods",), ("list",), ())]
    seen = [x for x in USUAL if x["objectRef"]["resource"] not in ("events", "leases")]
    kept = new(told([*seen, *log], objects, usual=False))
    assert ("work", "", ("events",), ("create", "patch"), ()) in kept
    assert ("work", "coordination.k8s.io", ("leases",), ("get", "update"), ()) in kept
    kept = new(told([*seen, *log], held([rule("*", "*", "*")], "work"), usual=False))
    assert ("work", "", ("events",), ("create", "patch"), ()) in kept
    assert ("work", "coordination.k8s.io", ("leases",), ("get", "create", "update"), ()) in kept
    # Its reads alone can be left out, too.
    log = [*seen, ev("create", "configmaps", "work", "x", who="alice"), ev("list", "pods", "work")]
    log = [x for x in log if x["objectRef"]["resource"] != "configmaps" or x["verb"] != "watch"]
    kept = new(told(log, held([rule("configmaps", "get delete")], "work"), usual=False))
    assert ("work", "", ("configmaps",), ("get",), ()) in kept and "delete" not in str(kept)


def test_a_wildcard_on_what_is_left_out() -> None:
    """How a chart often writes the role of a leader."""
    seen = [x for x in USUAL if x["objectRef"]["resource"] not in ("events", "leases")]
    log = [*seen, ev("list", "pods", "work")]
    for group, verbs in (("coordination.k8s.io", "*"), ("*", "*"), ("*", "get create update")):
        objects = held([rule("leases events", verbs, group), rule("pods secrets", "list")], "work")
        kept = new(told(log, objects, usual=False))
        assert ("work", group, ("events", "leases"), tuple(verbs.split()), ()) in kept, (group, verbs)
        assert "leases" not in str(new(told([ev("list", "pods", "work")], objects))), (group, verbs)


def test_what_is_kept_is_said() -> None:
    log = [ev("list", "pods", "work")]
    bind = rule("clusterroles", "bind escalate", RBAC)
    no_review = [*USUAL, *log]
    unread = [*log, review("app", "Metadata")]
    no_secrets = [x for x in no_review if x["objectRef"]["resource"] != "secrets"]
    for rules, lines, usual, can in (
        ([bind], log, True, "give rights it does not have"),
        ([rule("nodes/proxy", "get")], unread, True, "reach every kubelet"),
        ([rule("nodes/proxy", "get")], no_review, False, "reach every kubelet"),
        ([rule("secrets", "get")], no_secrets, False, "read every Secret"),
    ):  # fmt: skip
        objects = [*held([rule("pods", "list")], "work"), *held(rules)]
        r = told(lines, objects, usual=usual)
        assert r["verdict"] == "not-determined" and r["accounts"][0]["state"] == "kept", can
        said = r["notDetermined"][0]
        assert can in said["what"] and "no request shows whether it uses that" in said["what"]
        assert "Kept, and no request shows whether it uses them" in smallest.text(r)
        assert told(lines, objects, (said["acceptAs"],), usual=usual)["verdict"] == "ok"
    # One that an accepted account gets later needs a new yes.
    objects = held([rule("pods secrets", "list")], "work")
    key = told(log, objects)["findings"][0]["acceptAs"]
    assert told(log, [*objects, *held([bind])], (key,))["findings"][0]["accepted"] is False


def test_a_question_is_no_use() -> None:
    """`kubectl auth can-i '*' '*'` in a pod does not show that it needs everything."""
    log = [ev("list", "pods", "work")]
    every = {"resourceAttributes": {"verb": "*", "group": "*", "resource": "*"}}
    secrets = {"resourceAttributes": {"verb": "get", "group": "", "resource": "secrets", "namespace": "work"}}
    ask = {**ev("create", "selfsubjectaccessreviews.authorization.k8s.io", code=201), "requestObject": {"spec": every}}
    objects = held([rule("*", "*", "*")])
    for asked in (ask, {**review("app", **every), "user": {"username": "alice"}}):
        r = told([*log, asked], objects)
        assert r["findings"][0]["severity"] == "high" and "do anything" in r["findings"][0]["why"]
    assert "would now be told no" in str(told([*log, ask], objects)["accounts"][0]["notes"])
    for asked in (
        {**ask, "requestObject": {"spec": secrets}},
        {**review("app", **secrets), "user": {"username": "alice"}},
    ):
        r = told([*log, asked], held([rule("pods", "list"), rule("secrets", "get")], "work"))
        assert r["accounts"][0]["state"] == "kept" and "read every Secret" in str(r["notDetermined"])


def test_a_dangerous_one_among_many_that_are_kept() -> None:
    names = "pods configmaps endpoints nodes nodes/metrics nodes/proxy services namespaces"
    objects = held(
        [{"apiGroups": ["", "apps", "extensions"], "resources": names.split(), "verbs": ["get", "list", "watch"]}]
    )
    r = told([ev("list", "pods"), review("app", "Metadata")], objects)
    f = r["findings"][0]
    assert f["severity"] == "high" and r["accounts"][0]["state"] == "ready"
    assert "whether it uses them: reach every kubelet in the whole cluster, by " in smallest.text(r)
    # To give away one role by name can be as much as any.
    objects = held([rule("pods", "list"), rule("clusterroles", "bind", RBAC, "cluster-admin")])
    assert "give rights it does not have" in str(told([ev("list", "pods")], objects)["notDetermined"])


def test_leases_that_somebody_only_watches() -> None:
    objects = held([rule("leases", "get update", "coordination.k8s.io"), rule("pods", "list")], "work")
    seen = [x for x in USUAL if x["objectRef"]["resource"] != "leases" or x["verb"] == "watch"]
    kept = new(told([*seen, ev("list", "pods", "work")], objects, usual=False))
    assert ("work", "coordination.k8s.io", ("leases",), ("get", "update"), ()) in kept


def test_the_way_back_of_a_second_run() -> None:
    log = [ev("list", "pods", "work"), ev("get", "configmaps", "work", "a")]
    _, files = made(log, held([rule("*", "*")], "work"))
    mine = list(yaml.safe_load_all(files["1-new-rights.yaml"]))
    _, files = made(log, [*mine, *held([rule("secrets", "get")], "work")])
    # What was there is not in the file whose removal is a part of the way back.
    assert yaml.safe_load(files["1-new-rights.yaml"]) is None and "kubectl get -f" not in files["2-take-away.sh"]
    # Somebody changed the role that it wrote: the new one takes another name.
    mine[0]["rules"].append(rule("secrets", "get"))
    _, files = made(log, mine)
    again = list(yaml.safe_load_all(files["1-new-rights.yaml"]))
    assert again[0]["rules"] != mine[0]["rules"] and again[0]["metadata"]["name"] != mine[0]["metadata"]["name"]


def test_every_workload_that_could_run_as_it() -> None:
    template = {"spec": {"serviceAccountName": "app", "containers": [{"name": "c", "image": "x"}]}}

    def owner(kind: str, api: str, **spec: Any) -> Obj:
        return {"apiVersion": api, "kind": kind, "metadata": {"name": "w", "namespace": "work"},
                "spec": {"template": template, **spec}}  # fmt: skip

    objects = held([rule("pods secrets", "get list")], "work")
    log = [ev("list", "pods", "work")]
    for o in (owner("Deployment", "apps/v1", replicas=0), owner("Job", "batch/v1", suspend=True),
              owner("Rollout", "argoproj.io/v1alpha1", replicas=3)):  # fmt: skip
        r = told(log, [*objects, o, pod("other-0", 3, "other")])
        assert r["findings"] == [] and "/w: no start of it is in the log" in str(r["notDetermined"]), o["kind"]
    off = {**template, "spec": {**template["spec"], "automountServiceAccountToken": False}}
    assert told(log, [*objects, owner("Deployment", "apps/v1") | {"spec": {"template": off}}, pod("o", 3, "o")])[
        "findings"
    ]
    r = told(log, [*objects, {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "x", "namespace": "work"},
                              "spec": {"containers": [{"name": "c", "image": "x"}]}}])  # fmt: skip
    assert "no running pod is in the files" in str(r["notDetermined"])


def test_a_start_needs_time_after_it() -> None:
    objects = held([rule("pods secrets", "get list")], "work")
    log = [ev("list", "pods", "work")]
    # With a log of half an hour asked for, half an hour has to follow.
    day = 0.5 / 24
    assert told(log, [*objects, pod("web-0", 20)], days=day)["findings"]
    r = told(log, [*objects, pod("web-0", 50)], days=day)
    assert r["findings"] == [] and "no start of it is in the log" in str(r["notDetermined"])


def test_a_cron_job_ran_when_a_pod_of_it_asked() -> None:
    template = {"spec": {"serviceAccountName": "app", "containers": [{"name": "c", "image": "x"}]}}
    cron = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "tidy", "namespace": "work"},
            "status": {"lastScheduleTime": "2026-12-27T10:00:00Z"},
            "spec": {"schedule": "* * * * *", "jobTemplate": {"spec": {"template": template}}}}  # fmt: skip
    objects = [*held([rule("pods secrets", "get list")], "work"), cron, pod("other-0", 3, "other")]
    log = [ev("list", "pods", "work")]
    assert told(log, objects)["findings"] == []
    log[0]["user"]["extra"] = {"authentication.kubernetes.io/pod-name": ["tidy-29377000-bcdfg"]}
    assert told(log, objects)["findings"]
    assert told(log, objects, days=55 / 1440)["findings"] == []  # and the log ends 54 minutes after it
    job = {**cron, "kind": "Job", "metadata": {"name": "once", "namespace": "work"}, "spec": {"template": template}}
    for status, found in (({"startTime": at(5)}, True), ({"startTime": "2026-12-01T10:00:00Z"}, False), ({}, False)):
        r = told([ev("list", "pods", "work")], [*objects[:2], {**job, "status": status}, pod("other-0", 3, "other")])
        assert bool(r["findings"]) is found, status


def test_a_role_that_is_not_there() -> None:
    log = [ev("list", "pods", "work")]
    for objects in (held([])[1:], [*held([rule("pods", "list")], "work"), *held([])[1:]]):
        r = told(log, objects)
        assert r["verdict"] == "not-determined" and "ClusterRole app-role is not in the files" in str(
            r["notDetermined"]
        )
    files = [("x", load_documents(yaml.safe_dump_all(held([rule("pods", "list")]))))]
    r, _ = smallest.report(files, smallest.Trail(), set())
    assert "no Role and no RoleBinding is in the files" in str(r["notDetermined"])


def test_rights_of_everybody() -> None:
    for group, ns, level in (("system:serviceaccounts:work", "", "high"), ("system:authenticated", "work", "medium")):
        objects = held([rule("*", "*", "*")], ns)
        objects[1]["subjects"] = [{"kind": "Group", "name": group, "apiGroup": RBAC}]
        r = told([], objects)
        assert [(f["id"], f["severity"]) for f in r["findings"]] == [("rights-by-group", level)]
        assert "do anything" in r["findings"][0]["why"] and "gives rights to everybody in" in smallest.text(r)
        assert told([], objects, (r["findings"][0]["acceptAs"],))["verdict"] == "ok"
    r = told([], objects[1:])
    assert r["findings"] == [] and "its role is not in the files" in str(r["notDetermined"])
    objects[0]["rules"] = [rule("configmaps", "get")]
    assert told([], objects)["findings"] == []
    objects[0]["rules"], objects[1]["subjects"][0]["name"] = [rule("*", "*", "*")], "system:serviceaccounts:kube-system"
    assert told([], objects)["findings"] == []


def test_rights_in_every_namespace() -> None:
    objects = held([rule("secrets", "list watch")])
    log = [ev("list", "secrets", "work"), ev("watch", "secrets", "work")]
    r = told(log, objects)
    assert [f["title"] for f in r["findings"]] == [
        "work/app can read every Secret in the whole cluster, and used it in work"
    ]
    r, files = made(log, objects, narrow=True)
    assert (
        new(r) == [("work", "", ("secrets",), ("list", "watch"), ())]
        and "kind: RoleBinding" in files["1-new-rights.yaml"]
    )
    assert "ClusterRole" not in files["1-new-rights.yaml"] and "clusterrolebinding/app" in files["2-take-away.sh"]
    assert told([*log, ev("list", "secrets")], objects)["verdict"] == "ok"
    # One that is not dangerous is told, and is no finding.
    r = told([ev("get", "configmaps", "work", "a")], held([rule("configmaps", "get")]))
    assert r["verdict"] == "ok" and "used some of them in work alone" in smallest.text(r)
    # Of two rules for a thing the one with its name is enough.
    objects = held([rule("secrets", "get"), rule("secrets", "get", names="a")], "work")
    r = told([ev("get", "secrets", "work", "a")], objects)
    assert new(r) == [("work", "", ("secrets",), ("get",), ("a",))] and "read every Secret" in r["findings"][0]["why"]


def test_questions_about_rights() -> None:
    layers = "imagestreams/layers"
    objects = held(
        [rule(f"{layers} routes/custom-host", "get", "image.openshift.io"), rule("pods secrets", "get")], "work"
    )
    asks = {"namespace": "work", "verb": "get", "group": "", "resource": "secrets", "name": "s"}
    own = ev("create", "selfsubjectaccessreviews.authorization.k8s.io", code=201,
             requestObject={"spec": {"resourceAttributes": asks}})  # fmt: skip
    r = told([ev("get", "pods", "work", "p"), own], objects)
    # Parts that no client asks for stay, and what it asked about itself.
    assert ("work", "image.openshift.io", (layers, "routes/custom-host"), ("get",), ()) in new(r)
    assert ("work", "", ("pods", "secrets"), ("get",), ()) in new(r)
    r = told([ev("get", "pods", "work", "p"), {**own, "requestObject": None}], objects)
    assert "the log does not hold which: some programs stop" in str(r["notDetermined"])
    # It may ask about a right that it does not have, and the log need not hold the answer.
    other = {"spec": {"resourceAttributes": {**asks, "resource": "nodes"}}}
    r = told([ev("get", "pods", "work", "p"), {**own, "requestObject": other}], objects)
    assert "nodes" not in str(new(r)) and "the files do not allow" not in str(r["accounts"])
    # An administrator who asks for it says nothing of the account.
    acts = {"impersonatedUser": {"username": "system:serviceaccount:work:app"}, "user": {"username": "alice"}}
    r = told([{**own, **acts}], objects)
    assert "the log holds no request of it" in str(r["notDetermined"])
    r = told([ev("get", "pods", "work", "p"), review("app", "Metadata")], objects)
    assert "looks unused" in str(r["accounts"][0]["notes"])
    # No question of a kubelet at all is no answer either.
    objects = held([rule("nodes/metrics", "get"), rule("pods secrets", "list")])
    log = [ev("list", "pods")]
    assert "nodes/metrics" in str(new(told([*USUAL, *log], objects, usual=False)))
    assert "nodes/metrics" not in str(new(told(log, objects)))


def test_other_rights_that_the_api_server_asks_for() -> None:
    objects = held([rule("*", "*"), rule("*", "*", "admissionregistration.k8s.io"), rule("*", "*", "example.com")])
    policy = {"spec": {"paramKind": {"apiVersion": "example.com/v1", "kind": "Policy"}}}
    vap = "validatingadmissionpolicies.admissionregistration.k8s.io"
    r = told([ev("create", vap, "", "p", code=201, requestObject=policy)], objects)
    assert ("", "example.com", ("policies",), ("get",), ()) in new(r)
    owner = {"metadata": {"ownerReferences": [{"apiVersion": "example.com/v1", "kind": "Ingress", "name": "i",
                                               "blockOwnerDeletion": True}]}}  # fmt: skip
    r = told([ev("update", "configmaps", "work", "x", requestObject=owner)], objects)
    assert new(r) == [("", "", ("configmaps",), ("update",), ())]
    # Who may not write it there is not one who did more than the files allow.
    r = told([ev("update", "configmaps", "work", "x", requestObject=owner)], held([rule("configmaps", "update")]))
    assert "the files do not allow" not in str(r["accounts"])
    route = ev("list", "routes.route.openshift.io", who="alice")
    for log in ([route, ev("update", "configmaps", "work", "x", requestObject=owner)],
                [ev("update", "configmaps", "work", "x", requestObject=owner), route]):  # fmt: skip
        r = told(log, objects)
        assert ("", "", ("configmaps",), ("update", "delete"), ()) in new(r)
        assert ("", "example.com", ("ingresses/finalizers",), ("update",), ()) in new(r)
    # A quota refuses what the authorizer allowed.
    yes = {"annotations": {"authorization.k8s.io/decision": "allow"}}
    assert ("", "", ("pods",), ("create",), ()) in new(
        told([ev("create", "pods", "work", "p", code=403, **yes)], objects)
    )
    kept = held([rule("replicasets/finalizers", "*", "apps"), rule("secrets", "get")], "work")
    assert ("work", "apps", ("replicasets/finalizers",), ("update",), ()) in new(told([ev("list", "pods")], kept))


def test_a_role_too_large_or_wrong() -> None:
    many = " ".join(f"r{i}" for i in range(40))
    big = {"apiGroups": many.split(), "resources": many.split(), "verbs": many.split()}
    r = told([ev("list", "pods", "work")], held([big], "work"))
    assert "holds more than 20000 rights" in str(r["notDetermined"])
    everybody = held([big], "work")
    everybody[1]["subjects"] = [{"kind": "Group", "name": "system:authenticated", "apiGroup": RBAC}]
    assert "too large to look at" in str(told([], everybody)["notDetermined"])
    good = held([rule("pods secrets", "list")], "work")
    for part, value in (("rules", 5), ("roleRef", 5), ("subjects", 5), ("subjects", [5]), ("subjects", [{"name": 5}])):
        bad = held([rule("pods", "list")], "work", "second")
        bad[0 if part == "rules" else 1][part] = value
        r = told([ev("list", "pods", "work")], [*good, *bad])
        assert len(r["findings"]) == 1 and "RoleBinding work second" in str(r["notDetermined"]), part


def test_names_that_fit() -> None:
    long = [rights.Account("ServiceAccount", "a" * 60 + x, "n" * 40) for x in "bc"]
    names = {smallest._name(a, x) for a in long for x in ("one", "two")}
    assert len(names) == 4 and all(len(n) <= 63 for n in names)
    # A dash does not say where the namespace ends.
    assert (
        len(
            {
                smallest._name(rights.Account("ServiceAccount", *x), "")
                for x in (("app-web", "team"), ("web", "team-app"))
            }
        )
        == 2
    )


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

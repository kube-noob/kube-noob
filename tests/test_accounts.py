"""`kube-noob posture accounts` (G642): rights that wait for an account, and API tokens nobody uses."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import accounts
from kube_noob.cli import main
from kube_noob.yamlio import documents_from_objects

Obj = dict[str, Any]
NOON = dt.datetime(2026, 12, 20, 12, tzinfo=dt.UTC)
RBAC = "rbac.authorization.k8s.io"


def obj(kind: str, name: str, ns: str = "", api: str = "v1", **more: Any) -> Obj:
    meta = {"name": name, **({"namespace": ns} if ns else {}), **more.pop("meta", {})}
    return {"apiVersion": api, "kind": kind, "metadata": meta, **more}


def account(ns: str, name: str = "default") -> Obj:
    return obj("ServiceAccount", name, ns)


def role(name: str, *rules: Obj, ns: str = "") -> Obj:
    return obj("Role" if ns else "ClusterRole", name, ns, f"{RBAC}/v1", rules=list(rules))


def binding(name: str, to: str, *subjects: Obj, ns: str = "", kind: str = "ClusterRole", **meta: Any) -> Obj:
    ref = {"apiGroup": RBAC, "kind": kind, "name": to}
    what = "RoleBinding" if ns else "ClusterRoleBinding"
    return obj(what, name, ns, f"{RBAC}/v1", roleRef=ref, subjects=list(subjects), meta=meta)


def sa(ns: str, name: str) -> Obj:
    return {"kind": "ServiceAccount", "namespace": ns, "name": name}


def group(name: str) -> Obj:
    return {"kind": "Group", "apiGroup": RBAC, "name": name}


ALL: Obj = {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}
READ: Obj = {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}
#: A small whole cluster: every namespace with its default account, and a binding of each kind that waits for nobody.
BASE = [
    *(obj("Namespace", n) for n in ("default", "kube-system", "shop")),
    *(account(n) for n in ("default", "kube-system", "shop")),
    account("shop", "web"),
    role("cluster-admin", ALL),
    role("reader", READ),
    binding("web-reads", "reader", sa("shop", "web"), ns="shop"),
    binding("admins", "cluster-admin", group("system:masters")),
]


def run(*more: Obj, log: Any = None, accept: Any = (), base: list[Obj] = BASE, **kw: Any) -> Obj:
    files = [("export.yaml", documents_from_objects([*base, *more]))]
    held = accounts.read_log(log) if log is not None else None
    return accounts.report(files, held, accept, **kw)


def found(r: Obj) -> list[Obj]:
    return [f for f in r["findings"] if not f["accepted"]]


def open_(r: Obj) -> str:
    return "\n".join(x["what"] for x in r["notDetermined"])


# -- rights that wait ------------------------------------------------------------------------------------------------


def test_a_cluster_whose_accounts_all_exist_is_ok() -> None:
    r = run()
    assert (r["verdict"], accounts.exit_code(r), r["notDetermined"]) == ("ok", 0, []), open_(r)
    assert "No audit log is given" in accounts.text(r)


def test_a_binding_for_an_account_that_is_gone() -> None:
    r = run(binding("tiller", "cluster-admin", sa("shop", "deployer")))
    (f,) = found(r)
    assert (f["severity"], f["acceptAs"], accounts.exit_code(r)) == ("high", "waiting=shop/deployer", 1)
    assert "may do anything in the cluster" in f["detail"] and "edit and admin may" in f["detail"]
    assert (
        "ClusterRoleBinding" in f["fix"]
        and run(binding("tiller", "cluster-admin", sa("shop", "deployer")), accept=["waiting=shop/deployer"])["verdict"]
        == "ok"
    )


def test_small_rights_are_a_small_finding() -> None:
    (f,) = found(run(binding("b", "reader", sa("shop", "gone"), ns="shop")))
    assert f["severity"] == "low" and "reader" in f["title"]


@pytest.mark.parametrize(
    "subject",
    [
        {"kind": "ServiceAccount", "name": "gone"},  # in the namespace of the binding
        {"kind": "User", "apiGroup": RBAC, "name": "system:serviceaccount:shop:gone"},
    ],
)
def test_every_way_to_name_an_account(subject: Obj) -> None:
    (f,) = found(run(binding("b", "reader", subject, ns="shop")))
    assert f["acceptAs"] == "waiting=shop/gone"


def test_a_namespace_that_does_not_exist() -> None:
    for subject, who in ((sa("old", "bot"), "old/bot"), (group("system:serviceaccounts:old"), "every account of")):
        (f,) = found(run(binding("b", "cluster-admin", subject)))
        assert f["severity"] == "high" and who in f["title"] and "whoever may create one" in f["detail"]
    assert run(binding("b", "cluster-admin", group("system:serviceaccounts:shop")))["verdict"] == "ok"


def test_where_everybody_may_make_a_project_they_get_it() -> None:
    projects = [role("self-provisioner", READ), binding("sp", "self-provisioner", group("system:authenticated:oauth"))]
    (f,) = found(run(*projects, binding("b", "reader", sa("old", "bot"))))
    assert f["severity"] == "medium" and "everybody who signs in create it" in f["detail"]
    (f,) = found(run(*projects, binding("b", "reader", sa("kube-old", "bot"))))
    assert f["severity"] == "low", "nobody may name a project so"


def test_a_system_namespace_is_tidying_up() -> None:
    (f,) = found(run(binding("b", "cluster-admin", sa("kube-system", "tiller"))))
    assert f["severity"] == "low" and "tidying up" in f["detail"]


def test_what_kubernetes_binds_itself_is_a_note() -> None:
    label = {"labels": {"kubernetes.io/bootstrapping": "rbac-defaults"}}
    r = run(binding("system:controller:route-controller", "reader", sa("kube-system", "route-controller"), **label))
    assert r["verdict"] == "ok" and "Kubernetes makes itself" in r["notes"][0]


def test_an_export_without_the_accounts_settles_nothing() -> None:
    some = [o for o in BASE if o["kind"] != "ServiceAccount"]
    r = run(binding("b", "cluster-admin", sa("shop", "gone")), base=some)
    assert not found(r) and "do not hold all accounts" in open_(r) and accounts.exit_code(r) == 5
    chart = [account("shop", "web"), role("reader", READ), binding("b", "reader", sa("shop", "gone"), ns="shop")]
    r = run(base=chart)
    assert not found(r) and "namespace shop exist" in open_(r), "a chart does not say which accounts a namespace has"


def test_a_role_that_is_not_in_the_files_is_said() -> None:
    (f,) = found(run(binding("b", "elsewhere", sa("shop", "gone"))))
    assert f["severity"] == "medium" and "ClusterRole/elsewhere is not in the input" in f["detail"]


def test_an_export_without_bindings_is_not_ok() -> None:
    r = run(base=[o for o in BASE if "Binding" not in o["kind"]])
    assert "no ClusterRoleBinding is in the files" in open_(r) and accounts.exit_code(r) == 5


def test_a_subject_that_cannot_be_read_is_said() -> None:
    r = run(binding("b", "reader", {"kind": "Robot", "name": "x"}))
    assert "a subject of it cannot be read" in open_(r)


# -- tokens nobody uses ----------------------------------------------------------------------------------------------


def pod(name: str, who: str = "web", started: float = 60, ns: str = "shop", **spec: Any) -> Obj:
    token = {"projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}, "name": "api"}
    mount = {"name": "api", "mountPath": "/var/run/x"}
    held = {"nodeName": "n1", "serviceAccountName": who, "volumes": [token]}
    held["containers"] = [{"name": "c", "image": "i", "volumeMounts": [mount]}]
    status = {"phase": "Running", "startTime": f"{NOON + dt.timedelta(minutes=started):%Y-%m-%dT%H:%M:%SZ}"}
    owner = [{"kind": "ReplicaSet", "name": name.rpartition("-")[0], "controller": True}] if "-" in name else []
    return obj("Pod", name, ns, spec={**held, **spec}, status=status, meta={"ownerReferences": owner})


def event(
    hours: float, user: str = "system:serviceaccount:shop:web", of: str = "", verb: str = "get", **kw: Any
) -> str:
    at = (NOON + dt.timedelta(hours=hours)).isoformat()
    who: Obj = {"username": user}
    if of:
        who["extra"] = {"authentication.kubernetes.io/pod-name": [of]}
    ref = {"resource": kw.get("resource", "configmaps"), "namespace": "shop", "name": "x"}
    return json.dumps(
        {
            "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "stage": "ResponseComplete",
            "auditID": f"{hours}-{user}-{of}", "verb": verb, "objectRef": ref, "user": who, "requestURI": "/api",
            "requestReceivedTimestamp": at, "stageTimestamp": at, "responseStatus": {"code": kw.get("code", 200)},
        }
    )  # fmt: skip


#: Two days of a log in which another account reads
DAYS = [event(0, "system:serviceaccount:kube-system:x"), event(48, "system:serviceaccount:kube-system:x")]


def test_a_token_nobody_used() -> None:
    r = run(pod("web-1"), log=DAYS, every_api_server=True)
    (f,) = found(r)
    assert f["title"] == "ReplicaSet/shop/web holds a token of shop/web and sent no request with it in 2 days"
    assert f["severity"] == "medium" and "ClusterRole/reader" in f["detail"] and "automount" in f["fix"]
    assert run(pod("web-1"), log=DAYS, every_api_server=True, accept=[f["acceptAs"]])["verdict"] == "ok"


def test_a_token_that_takes_the_cluster_comes_first() -> None:
    more = [account("shop", "boss"), binding("boss", "cluster-admin", sa("shop", "boss"))]
    r = run(pod("web-1"), pod("big-1", "boss"), *more, log=DAYS, every_api_server=True)
    assert [f["severity"] for f in found(r)] == ["high", "medium"]


@pytest.mark.parametrize("code", [200, 403])
def test_a_request_of_the_pod_is_a_use(code: int) -> None:
    r = run(pod("web-1"), log=[*DAYS, event(5, of="web-1", code=code)], every_api_server=True)
    assert r["verdict"] == "ok", open_(r)


def test_two_workloads_with_one_account_are_told_apart() -> None:
    held = [pod("web-1"), pod("job-1")]
    r = run(*held, log=[*DAYS, event(5, of="web-1")], every_api_server=True)
    assert [f["objects"] for f in found(r)] == [["ReplicaSet/shop/job"]]
    for unclear in (event(5), event(5, of="gone-7")):
        assert run(*held, log=[*DAYS, unclear], every_api_server=True)["verdict"] == "ok", "it can be of either"


def test_one_api_server_of_several_settles_nothing() -> None:
    r = run(pod("web-1"), log=DAYS)
    assert not found(r) and "--every-api-server" in open_(r) and "ReplicaSet/shop/web" in open_(r)


@pytest.mark.parametrize("started", [-600, 48 * 60 - 5])
def test_a_start_the_log_did_not_see_settles_nothing(started: float) -> None:
    r = run(pod("web-1", started=started), log=DAYS, every_api_server=True)
    assert not found(r) and "asks once, at its start" in open_(r)
    r = run(pod("web-1", started=started), pod("web-2"), log=DAYS, every_api_server=True)
    assert len(found(r)) == 1, "one start that was seen is enough"


@pytest.mark.parametrize(
    ("log", "why"),
    [
        ([], "holds no event"),
        ([event(0, "alice"), event(48, "alice")], "holds no read by an account"),
        ([event(0, verb="create"), event(48, verb="create")], "holds no read by an account"),
        ([DAYS[0], event(5, "alice")], "covers 5.0 hours"),
    ],
)
def test_a_log_that_cannot_say_it(log: list[str], why: str) -> None:
    r = run(pod("job-1"), log=log, every_api_server=True)
    assert not found(r) and why in open_(r) and accounts.exit_code(r) == 5


def test_an_export_without_pods_is_not_ok() -> None:
    assert "no running pod is in the files" in open_(run(log=DAYS, every_api_server=True))


def test_a_token_that_gives_nothing_is_a_note() -> None:
    r = run(pod("web-1", "default"), log=DAYS, every_api_server=True)
    assert r["verdict"] == "ok" and "gives nothing" in r["notes"][0]


def test_a_token_for_somebody_else_is_not_counted() -> None:
    vault = {"projected": {"sources": [{"serviceAccountToken": {"path": "token", "audience": "vault"}}]}, "name": "api"}
    r = run(pod("web-1", volumes=[vault]), log=DAYS, every_api_server=True)
    assert not found(r) and "no running pod with a token" in open_(r)


def test_who_asked_whose_a_token_is_is_told() -> None:
    log = [*DAYS, event(3, "system:serviceaccount:vault:vault", verb="create", resource="tokenreviews")]
    r = run(pod("web-1"), log=log, every_api_server=True)
    assert "system:serviceaccount:vault:vault asked the API server" in r["notes"][0]
    log = [*DAYS, event(3, "system:node:n1", verb="create", resource="tokenreviews")]
    assert run(pod("web-1"), log=log, every_api_server=True)["notes"] == []


def test_lines_that_are_no_event_are_said() -> None:
    r = run(pod("web-1"), log=[*DAYS, "{broken", '{"a": 1}'], every_api_server=True)
    assert "2 line(s) of the audit log" in open_(r)


def test_nothing_is_accepted_that_was_not_printed() -> None:
    r = run(accept=["waiting=x/y"])
    assert "nothing here is accepted as waiting=x/y" in open_(r) and accounts.exit_code(r) == 5


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    held = {"apiVersion": "v1", "kind": "List", "items": [*BASE, pod("web-1")]}
    (tmp_path / "e.json").write_text(json.dumps(held))
    (tmp_path / "audit.log").write_text("\n".join(DAYS))
    args = ["posture", "accounts", "-f", str(tmp_path / "e.json")]
    assert main(args) == 0
    capsys.readouterr()
    assert main([*args, "--audit-log", str(tmp_path / "audit.log"), "--every-api-server"]) == 1
    said = capsys.readouterr().out
    assert "MEDIUM ReplicaSet/shop/web holds a token" in said and "2 request(s) in the audit log" in said
    assert main([*args, "--every-api-server"]) == 2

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
PULL: Obj = {
    "apiGroups": ["", "image.openshift.io"],
    "resources": ["imagestreams/layers"],
    "verbs": ["get"],
}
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
    assert f["severity"] == "high" and f["acceptAs"].startswith("waiting=shop/deployer@") and accounts.exit_code(r) == 1
    assert "may do anything in the cluster" in f["detail"] and "edit and admin may" in f["detail"]
    assert "ClusterRoleBinding" in f["fix"]


def test_what_is_accepted_is_these_bindings_with_these_roles() -> None:
    small = binding("b", "reader", sa("shop", "gone"), ns="shop")
    (f,) = found(run(small))
    assert run(small, accept=[f["acceptAs"]])["verdict"] == "ok"
    for more in (binding("c", "cluster-admin", sa("shop", "gone")), binding("d", "reader", sa("shop", "gone"))):
        r = run(small, more, accept=[f["acceptAs"]])
        assert len(found(r)) == 1 and "nothing here is accepted as" in open_(r)
    grown = [o for o in BASE if o["metadata"]["name"] != "reader"] + [role("reader", ALL)]
    assert len(found(run(small, base=grown, accept=[f["acceptAs"]]))) == 1, "the same role gives more"
    other = binding("b", "cluster-admin", sa("shop", "gone"), ns="shop")
    assert len(found(run(other, accept=[f["acceptAs"]]))) == 1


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
    assert f["acceptAs"].startswith("waiting=shop/gone@")


def test_a_namespace_that_does_not_exist() -> None:
    for subject, who in ((sa("old", "bot"), "old/bot"), (group("system:serviceaccounts:old"), "every account of")):
        (f,) = found(run(binding("b", "cluster-admin", subject)))
        assert f["severity"] == "high" and who in f["title"] and "whoever may create one" in f["detail"]
    assert run(binding("b", "cluster-admin", group("system:serviceaccounts:shop")))["verdict"] == "ok"


def test_where_everybody_may_make_a_project_they_get_it() -> None:
    projects = [role("self-provisioner", READ), binding("sp", "self-provisioner", group("system:authenticated:oauth"))]
    (f,) = found(run(*projects, binding("b", "reader", sa("old", "bot"))))
    assert f["severity"] == "medium" and "everybody who signs in create it" in f["detail"]
    for name in ("kube-old", "default-team"):
        (f,) = found(run(*projects, binding("b", "reader", sa(name, "bot"))))
        assert (f["severity"] == "low") is (name == "kube-old"), "nobody may ask for a project with that prefix"


OPENSHIFT = [account(n) for n in ("openshift", "openshift-config", "openshift-infra")]


def test_a_system_namespace_is_a_note() -> None:
    """Whoever creates accounts there runs the cluster, and Kubernetes and OpenShift bind some that are not there."""
    r = run(binding("b", "cluster-admin", sa("kube-system", "tiller")))
    assert r["verdict"] == "ok" and "Rights wait for kube-system/tiller" in r["notes"][0]
    late = binding("b", "cluster-admin", sa("openshift-infra", "gone"))
    assert run(*OPENSHIFT, late)["verdict"] == "ok"
    for ns, more in (("openshift-infra", [account("openshift-infra")]), ("kube-public", [account("kube-public")])):
        (f,) = found(run(*more, binding("b", "cluster-admin", sa(ns, "gone"))))
        assert f["severity"] == "high", "the name alone keeps nobody out"


def test_a_label_or_a_prefix_hides_nothing() -> None:
    label = {"labels": {"kubernetes.io/bootstrapping": "rbac-defaults"}}
    (f,) = found(run(binding("system:x", "cluster-admin", sa("shop", "gone"), **label)))
    assert f["severity"] == "high"
    (f,) = found(run(account("kube-prometheus"), binding("b", "cluster-admin", sa("kube-prometheus", "op"))))
    assert f["severity"] == "high", "anybody may have a namespace whose name starts with kube-"


def test_the_same_binding_twice_is_one() -> None:
    one = binding("b", "reader", sa("shop", "gone"))
    (f,) = found(run(one, {**one, "metadata": {**one["metadata"], "resourceVersion": "7"}}))
    assert "1 binding(s)" in f["title"]


@pytest.mark.parametrize("kind", [["ServiceAccount"], {}, None])
def test_a_subject_of_an_odd_kind_does_not_stop_it(kind: Any) -> None:
    r = run(binding("b", "reader", {"kind": kind, "name": "x"}, {"kind": "Group", "name": "system:serviceaccounts:"}))
    assert not found(r) and "a subject of it cannot be read" in open_(r)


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
    began = f"{NOON + dt.timedelta(minutes=started):%Y-%m-%dT%H:%M:%SZ}"
    ran = [{"name": "c", "state": {"running": {"startedAt": began}}}]
    status = {"phase": "Running", "startTime": began, "containerStatuses": ran}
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


OTHER = "system:serviceaccount:kube-system:x"
#: Two days of a log in which another account reads, without an hour missing
DAYS = [event(h, OTHER) for h in range(50)]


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


def test_a_request_without_a_time_is_a_use_too() -> None:
    late = json.loads(event(5, of="web-1"))
    late |= {"requestReceivedTimestamp": "2026-12-20T17:00:00", "stageTimestamp": "2026-12-20T17:00:00"}
    r = run(pod("web-1"), log=[*DAYS, json.dumps(late)], every_api_server=True)
    assert not found(r) and "do not say when it was" in open_(r)


def test_two_workloads_with_one_account_are_told_apart() -> None:
    held = [pod("web-1"), pod("job-1")]
    r = run(*held, log=[*DAYS, event(5, of="web-1")], every_api_server=True)
    assert [f["objects"] for f in found(r)] == [["ReplicaSet/shop/job"]]
    for unclear in (event(5), event(5, of="gone-7")):
        assert run(*held, log=[*DAYS, unclear], every_api_server=True)["verdict"] == "ok", "it can be of either"


def test_one_api_server_of_several_settles_nothing() -> None:
    r = run(pod("web-1"), log=DAYS)
    assert not found(r) and "--every-api-server" in open_(r) and "ReplicaSet/shop/web" in open_(r)


@pytest.mark.parametrize("started", [-600, 26 * 60, 48 * 60 - 5])
def test_a_start_without_a_day_of_log_after_it_settles_nothing(started: float) -> None:
    r = run(pod("web-1", started=started), log=DAYS, every_api_server=True)
    assert not found(r) and "asks once, at its start" in open_(r)
    r = run(pod("web-1", started=started), pod("web-2"), log=DAYS, every_api_server=True)
    assert len(found(r)) == 1, "one start that was seen is enough"


def test_a_pod_that_never_ran_did_not_choose_not_to_ask() -> None:
    waits = pod("web-1")
    waits["status"] |= {"phase": "Pending", "containerStatuses": [{"name": "c", "state": {"waiting": {}}}]}
    assert not found(run(waits, log=DAYS, every_api_server=True))
    half = pod("web-1", containers=[*pod("x")["spec"]["containers"], {"name": "d", "image": "i"}])
    assert not found(run(half, log=DAYS, every_api_server=True)), "one of two containers waits"


def test_hours_that_are_missing_are_not_observed() -> None:
    hole = [event(h, OTHER) for h in (*range(7), *range(42, 49))]
    r = run(pod("web-1", started=20 * 60), log=hole, every_api_server=True)
    assert not found(r) and "covers 6.0 hours without one missing" in open_(r)
    late = [event(h, OTHER) for h in (0, *range(20, 60))]
    r = run(pod("web-1", started=60), pod("job-1", started=21 * 60), log=late, every_api_server=True)
    assert [f["objects"] for f in found(r)] == [["ReplicaSet/shop/job"]] and "in 1 day" in found(r)[0]["title"]
    hidden = [event(h, OTHER) for h in (*range(10), 10.001, 11.999, *range(12, 60))]
    assert not found(run(pod("web-1", started=10.5 * 60), log=hidden, every_api_server=True)), "nearly two hours"
    far = [*(event(h, OTHER) for h in range(3)), event(5000, OTHER)]
    assert "covers 2.0 hours" in open_(run(pod("web-1"), log=far, every_api_server=True)), "one wrong clock is no span"


@pytest.mark.parametrize(
    ("log", "why"),
    [
        ([], "holds no event"),
        ([event(h, "alice") for h in range(50)], "holds no read by an account"),
        ([event(h, verb="create") for h in range(50)], "holds no read by an account"),
        ([event(h, OTHER) for h in range(6)], "covers 5.0 hours"),
        ([json.dumps({"nextToken": "x", "events": [{"message": e} for e in DAYS]})], "one page of a longer answer"),
        (
            [json.dumps({"category": "kube-audit-admin", "properties": {"log": e}}) for e in DAYS],
            "leaves out every get and list",
        ),
    ],
)
def test_a_log_that_cannot_say_it(log: list[str], why: str) -> None:
    r = run(pod("job-1"), log=log, every_api_server=True)
    assert not found(r) and why in open_(r) and accounts.exit_code(r) == 5
    assert "acceptAs" not in r["notDetermined"][0], "it is answered by another log, and not by a yes"


def test_two_categories_of_aks_in_one_log() -> None:
    wrap = [json.dumps({"category": "kube-audit", "properties": {"log": e}}) for e in DAYS]
    use = json.dumps({"category": "kube-audit-admin", "properties": {"log": event(5, of="web-1", verb="create")}})
    r = run(pod("web-1"), pod("job-1"), log=[*wrap, use], every_api_server=True)
    assert [f["objects"] for f in found(r)] == [["ReplicaSet/shop/job"]]


def test_what_is_accepted_about_the_api_servers_is_these_workloads() -> None:
    said = run(pod("web-1"), log=DAYS)["notDetermined"][0]["acceptAs"]
    assert run(pod("web-1"), log=DAYS, accept=[said])["verdict"] == "ok"
    assert run(pod("web-1"), pod("job-1"), log=DAYS, accept=[said])["verdict"] == "not-determined"


def test_an_export_without_pods_is_not_ok() -> None:
    assert "no running pod is in the files" in open_(run(log=DAYS, every_api_server=True))


def test_a_token_that_gives_nothing_is_a_note() -> None:
    r = run(pod("web-1", "default"), log=DAYS, every_api_server=True)
    assert r["verdict"] == "ok" and "no rights of its own" in r["notes"][0]
    everybody = [
        binding("system:service-account-issuer-discovery", "reader", group("system:serviceaccounts")),
        role("system:image-puller", PULL),
        binding("system:image-pullers", "system:image-puller", group("system:serviceaccounts:shop"), ns="shop"),
        binding("system:discovery", "reader", group("system:authenticated")),
    ]
    assert run(*everybody, pod("web-1", "default"), log=DAYS, every_api_server=True)["verdict"] == "ok"
    everybody[1] = role("system:image-puller", READ)  # the name of the role is not what it gives
    (f,) = found(run(*everybody, pod("web-1", "default"), log=DAYS, every_api_server=True))
    assert "system:image-puller" in f["detail"]
    of_shop = binding("all", "reader", group("system:serviceaccounts:shop"), ns="shop")
    (f,) = found(run(of_shop, pod("web-1", "default"), log=DAYS, every_api_server=True))
    assert f["severity"] == "medium" and "ClusterRole/reader" in f["detail"]
    whole = binding("oops", "cluster-admin", group("system:serviceaccounts"))
    (f,) = found(run(whole, pod("web-1", "default"), log=DAYS, every_api_server=True))
    assert f["severity"] == "high"


def test_a_token_for_somebody_else_is_not_counted() -> None:
    vault = {"projected": {"sources": [{"serviceAccountToken": {"path": "token", "audience": "vault"}}]}, "name": "api"}
    r = run(pod("web-1", volumes=[vault]), log=DAYS, every_api_server=True)
    assert not found(r) and "no running pod with a token for the API server" in open_(r)


def test_who_asked_whose_a_token_is_is_told() -> None:
    log = [*DAYS, event(3, "system:serviceaccount:vault:vault", verb="create", resource="tokenreviews")]
    r = run(pod("web-1"), log=log, every_api_server=True)
    assert "system:serviceaccount:vault:vault asked the API server" in r["notes"][0]
    log = [*DAYS, event(3, "system:node:n1", verb="create", resource="tokenreviews")]
    assert "a kubelet asked" in run(pod("web-1"), log=log, every_api_server=True)["notes"][0]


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
    assert "MEDIUM ReplicaSet/shop/web holds a token" in said and "50 request(s) in the audit log" in said
    assert main([*args, "--every-api-server"]) == 2

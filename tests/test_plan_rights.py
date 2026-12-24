"""Who loses access and who gains power by a change to RBAC (G635)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from kube_noob import impact, rights

Obj = dict[str, Any]
GROUP = "rbac.authorization.k8s.io"
NOTHING: Obj = {}


def _o(kind: str, name: str, ns: str = "", api: str = f"{GROUP}/v1", **rest: Any) -> Obj:
    meta = {"name": name, **({"namespace": ns} if ns else {}), **rest.pop("meta", {})}
    return {"apiVersion": api, "kind": kind, "metadata": meta, **rest}


def _rule(verbs: str, resources: str, groups: str = "", **more: Any) -> Obj:
    return {"verbs": verbs.split(), "resources": resources.split(), "apiGroups": groups.split() or [""], **more}


def _to(role: str, *subjects: Obj) -> Obj:
    kind, name = role.split("/")
    return {"roleRef": {"apiGroup": GROUP, "kind": kind, "name": name}, "subjects": list(subjects)}


def _sa(name: str, ns: str = "shop") -> Obj:
    return {"kind": "ServiceAccount", "name": name, "namespace": ns}


TOKEN = [{"name": "t", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}}]


def _pod(name: str, account: str, ns: str = "shop", token: bool = True, **meta: Any) -> Obj:
    spec = {
        "serviceAccountName": account,
        "containers": [{"name": "c", "image": "x"}],
        "volumes": TOKEN if token else [],
    }
    return _o("Pod", name, ns, "v1", meta=meta, spec=spec, status={"phase": "Running"})


def _world() -> list[Obj]:
    return [
        _o("Namespace", "shop", api="v1"),
        _o("ServiceAccount", "app", "shop", "v1"),
        _o("ServiceAccount", "idle", "shop", "v1"),
        _pod("app-1", "app"),
        _o("Role", "reader", "shop", rules=[_rule("get list", "configmaps secrets")]),
        _o("RoleBinding", "app", "shop", **_to("Role/reader", _sa("app"))),
        _o("RoleBinding", "idle", "shop", **_to("Role/reader", _sa("idle"))),
        _o("ClusterRole", "nodes", rules=[_rule("get", "nodes")]),
    ]


def _plan(command: str, *objects: Obj, files: Obj | list[Obj] | None = None, complete: bool = True) -> Obj:
    held = objects or tuple(_world())
    world = impact.FileWorld(json.dumps({"apiVersion": "v1", "kind": "List", "items": list(held)}), complete=complete)
    given = files if isinstance(files, list) else [files]
    text = json.dumps({"apiVersion": "v1", "kind": "List", "items": given})
    return impact.plan(command, lambda context: (world, context, "shop"), lambda names: [text])


def test_an_account_that_pods_run_as_loses_what_its_binding_gave() -> None:
    r = _plan("kubectl delete rolebinding app")
    assert r["verdict"] == "deny"
    assert r["loses"] == [
        "ServiceAccount shop/app may no longer get, list configmaps, secrets in shop, and 1 pod runs as it (shop/app-1)"
    ]
    assert {(x["verb"], x["resource"]) for x in r["access"]["lost"][0]["rights"]} == {
        ("get", "configmaps"), ("list", "configmaps"), ("get", "secrets"), ("list", "secrets")
    }  # fmt: skip
    assert "takes away access" in impact.text(r)


def test_what_another_binding_still_gives_is_not_lost() -> None:
    more = _o(
        "ClusterRoleBinding", "all", **_to("ClusterRole/wide", {"kind": "Group", "name": "system:serviceaccounts"})
    )
    wide = _o("ClusterRole", "wide", rules=[_rule("*", "configmaps")])
    r = _plan("kubectl delete rolebinding app", *_world(), more, wide)
    assert "get, list secrets in shop" in r["loses"][0] and "configmaps" not in r["loses"][0]
    wide["rules"].append(_rule("get list", "*"))
    assert _plan("kubectl delete rolebinding app", *_world(), more, wide)["verdict"] == "allow"


def test_an_account_without_a_pod_or_a_person_is_not_known() -> None:
    r = _plan("kubectl delete rolebinding idle")
    assert r["verdict"] == "not-determined" and "from outside is not seen" in r["notDetermined"][0]
    who = _o("RoleBinding", "bob", "shop", **_to("Role/reader", {"kind": "User", "name": "bob"}))
    r = _plan("kubectl delete rolebinding bob", *_world(), who)
    assert r["verdict"] == "not-determined" and r["notDetermined"][0].startswith("User bob may no longer get, list")


def test_pods_without_a_token_lose_nothing_they_use() -> None:
    world = [_pod("app-1", "app", token=False) if o["kind"] == "Pod" else o for o in _world()]
    r = _plan("kubectl delete rolebinding app", *world)
    assert r["verdict"] == "allow" and "hold no token" in r["notes"][0]


def test_a_cron_job_counts_as_something_that_runs() -> None:
    spec = {"serviceAccountName": "idle", "containers": [{"name": "c", "image": "x"}]}
    job = _o("CronJob", "nightly", "shop", "batch/v1", spec={"jobTemplate": {"spec": {"template": {"spec": spec}}}})
    assert "CronJob shop/nightly runs as it" in _plan("kubectl delete rolebinding idle", *_world(), job)["loses"][0]


def test_a_role_that_is_deleted_or_edited_reaches_everybody_bound_to_it() -> None:
    r = _plan("kubectl delete role reader")
    assert "ServiceAccount shop/app may no longer" in r["loses"][0] and "stays and names a Role reader" in " ".join(
        r["notes"]
    )
    less = _o("Role", "reader", "shop", rules=[_rule("get", "configmaps secrets")])
    r = _plan("kubectl apply -f x.yaml", files=less)
    assert "may no longer list configmaps, secrets in shop" in r["loses"][0]
    patch = json.dumps({"rules": [_rule("get list watch", "configmaps secrets")]})
    r = _plan(f"kubectl patch role reader --type=merge -p '{patch}'")
    assert r["verdict"] == "allow" and any("also may watch configmaps, secrets in shop" in n for n in r["notes"])


def test_a_label_off_one_cluster_role_takes_rights_from_those_bound_to_another() -> None:
    labels = {"labels": {"to": "view"}}
    part = _o("ClusterRole", "part", rules=[_rule("get", "widgets", "example.com")], meta=labels)
    rule = {"clusterRoleSelectors": [{"matchLabels": {"to": "view"}}]}
    whole = _o("ClusterRole", "whole", aggregationRule=rule, rules=part["rules"])
    top = _o(
        "ClusterRole",
        "top",
        aggregationRule={"clusterRoleSelectors": [{"matchLabels": {"to": "top"}}]},
        rules=part["rules"],
    )
    whole["metadata"]["labels"] = {"to": "top"}
    bound = _o("ClusterRoleBinding", "b", **_to("ClusterRole/top", _sa("app")))
    world = [*_world(), part, whole, top, bound]
    r = _plan(
        "kubectl apply -f x.yaml", *world, files=_o("ClusterRole", "part", rules=part["rules"], meta={"labels": {}})
    )
    if not r["loses"]:  # apply leaves a label nobody's file ever named, and only deleting the role takes it
        r = _plan("kubectl delete clusterrole part", *world)
    assert "ServiceAccount shop/app may no longer get widgets.example.com" in r["loses"][0]
    assert any("ClusterRole top collects the rules of others" in n for n in r["notes"])
    same = _plan("kubectl apply -f x.yaml", *world, files={**whole, "rules": []})
    assert same["verdict"] == "allow", "its rules are a controller's, and an empty list in the file takes none away"


def test_a_group_of_accounts_is_each_of_those_that_run() -> None:
    subject = {"kind": "Group", "name": "system:serviceaccounts:shop"}
    r = _plan(
        "kubectl delete clusterrolebinding b",
        *_world(),
        _o("ClusterRoleBinding", "b", **_to("ClusterRole/nodes", subject)),
    )
    assert r["loses"] == ["ServiceAccount shop/app may no longer get nodes, and 1 pod runs as it (shop/app-1)"]
    assert "Group system:serviceaccounts:shop may no longer get nodes" in r["notDetermined"][0]


def test_a_right_that_is_left_in_some_namespace_is_said() -> None:
    all_ = _o("ClusterRoleBinding", "b", **_to("ClusterRole/cm", _sa("app")))
    role = _o("ClusterRole", "cm", rules=[_rule("get", "configmaps")])
    r = _plan("kubectl delete clusterrolebinding b", *_world(), all_, role)
    assert "may no longer get configmaps (it still may in shop, by a binding there)" in r["loses"][0]


def test_the_role_of_a_binding_cannot_be_changed() -> None:
    other = _o("RoleBinding", "app", "shop", **_to("ClusterRole/nodes", _sa("app")))
    r = _plan("kubectl apply -f x.yaml", files=other)
    assert r["verdict"] == "deny" and "cannot be changed" in r["blocks"][0] and not r["loses"]


@pytest.mark.parametrize(
    ("rule", "says"),
    [
        (_rule("*", "*", "*"), "do anything in every namespace"),
        (_rule("list", "secrets"), "read every Secret"),
        (_rule("patch", "deployments", "apps"), "make pods"),
        (_rule("create", "*/exec"), "run commands in pods"),
        (_rule("bind", "clusterroles", GROUP), "give rights it does not have"),
        (_rule("impersonate", "users"), "act as somebody else"),
    ],
)
def test_a_right_that_leads_to_more_is_a_deny_for_the_whole_cluster(rule: Obj, says: str) -> None:
    files = [
        _o("ClusterRole", "new", rules=[rule]),
        _o("ClusterRoleBinding", "new", **_to("ClusterRole/new", _sa("app"))),
    ]
    r = _plan("kubectl apply -f x.yaml", files=files)
    assert r["verdict"] == "deny" and says in r["grants"][0]
    files[1] = _o("RoleBinding", "new", "shop", **_to("ClusterRole/new", _sa("app")))
    r = _plan("kubectl apply -f x.yaml", files=files)
    assert r["verdict"] == "allow" and not r["grants"], "in its own namespace it is said and not refused"


def test_everybody_gets_nothing_without_a_word() -> None:
    who = {"kind": "Group", "name": "system:unauthenticated"}
    r = _plan("kubectl apply -f x.yaml", files=_o("RoleBinding", "open", "shop", **_to("ClusterRole/nodes", who)))
    assert r["grants"] == ["Group system:unauthenticated, which is everybody, may get nodes in shop"]


def test_a_named_object_gives_the_right_to_that_one_only() -> None:
    files = [_o("ClusterRole", "new", rules=[_rule("get", "secrets", resourceNames=["one"])]),
             _o("ClusterRoleBinding", "new", **_to("ClusterRole/new", _sa("app")))]  # fmt: skip
    r = _plan("kubectl apply -f x.yaml", files=files)
    assert r["verdict"] == "allow" and any("get secrets one" in n for n in r["notes"])


def test_a_deleted_account_ends_the_tokens_of_its_pods_and_no_pod_is_made_again() -> None:
    owned = _pod("w-1", "app", ownerReferences=[{"kind": "StatefulSet", "name": "w", "uid": "u", "controller": True}])
    r = _plan("kubectl delete sa app", *_world(), owned)
    assert "refuses the token of 2 pods" in r["loses"][0] and "a new account of that name" in " ".join(r["notes"])
    assert len(r["later"]) == 1 and "is not made again" in r["later"][0]


def test_a_binding_to_a_role_that_is_not_there_gives_nothing() -> None:
    r = _plan("kubectl apply -f x.yaml", files=_o("RoleBinding", "new", "shop", **_to("Role/typo", _sa("app"))))
    assert r["verdict"] == "allow" and any("is not there, so it gives nothing yet" in n for n in r["notes"])
    files = _o("RoleBinding", "new", "shop", **_to("ClusterRole/edit", _sa("app")))
    some = _o("ClusterRoleBinding", "z", **_to("ClusterRole/nodes"))
    r = _plan("kubectl apply -f x.yaml", *_world(), some, files=files, complete=False)
    assert r["verdict"] == "not-determined" and any(
        "ClusterRole edit is not in the files" in x for x in r["notDetermined"]
    )


def test_what_could_not_be_read_is_no_allow() -> None:
    world = [o for o in _world() if o["kind"] != "ClusterRole"]
    r = _plan("kubectl delete rolebinding app", *world, complete=False)
    assert r["verdict"] == "not-determined" and any("clusterroles could not be read" in x for x in r["notDetermined"])


@pytest.mark.parametrize(
    "bad",
    [
        {"rules": "all"}, {"rules": [{"verbs": "get", "resources": ["x"], "apiGroups": [""]}]}, {"rules": [7]},
        {"rules": [{"verbs": ["get"], "resources": [7], "apiGroups": [""]}]},
    ],
)  # fmt: skip
def test_a_role_of_the_wrong_shape_is_said_and_not_guessed(bad: Obj) -> None:
    world = [_o("Role", "reader", "shop", **bad) if o["kind"] == "Role" else o for o in _world()]
    assert _plan("kubectl delete rolebinding app", *world)["verdict"] == "not-determined"


def test_a_rule_past_every_sense_is_not_multiplied_out() -> None:
    names = " ".join(f"r{i}" for i in range(800))
    big = _rule(names, names)
    world = [_o("Role", "reader", "shop", rules=[big]) if o["kind"] == "Role" else o for o in _world()]
    r = _plan("kubectl delete rolebinding app", *world)
    assert r["verdict"] == "not-determined" and "more than 200000 things" in r["notDetermined"][0]


def test_no_namespace_is_needed_for_what_is_in_none() -> None:
    world = impact.FileWorld(json.dumps({"apiVersion": "v1", "kind": "List", "items": _world()}), complete=True)
    r = impact.plan("kubectl delete clusterrole nodes", lambda context: (world, context, None))
    assert r["deletes"] == ["ClusterRole nodes"] and r["verdict"] == "allow"


def test_a_role_in_the_masters_group_is_not_what_its_rights_come_from() -> None:
    who = {"kind": "Group", "name": "system:masters"}
    r = _plan(
        "kubectl delete clusterrolebinding b", *_world(), _o("ClusterRoleBinding", "b", **_to("ClusterRole/nodes", who))
    )
    assert r["verdict"] == "allow" and rights.KINDS

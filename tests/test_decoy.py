"""A credential that opens nothing and gives away whoever touches it (G646)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import decoy, impact
from kube_noob.cli import main
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
RBAC = "rbac.authorization.k8s.io/v1"
ME, SECRET = "system:serviceaccount:shop:deployer", "deployer-token"


def _role(name: str, *rules: tuple[str, str, str], group: str = "system:authenticated", urls: Any = None) -> list[Obj]:
    held = [{"verbs": [v], "apiGroups": [g], "resources": [r]} for v, g, r in rules]
    held += [{"verbs": ["get"], "nonResourceURLs": urls}] if urls else []
    return [
        {"apiVersion": RBAC, "kind": "ClusterRole", "metadata": {"name": name}, "rules": held},
        {"apiVersion": RBAC, "kind": "ClusterRoleBinding", "metadata": {"name": name},
         "roleRef": {"kind": "ClusterRole", "name": name}, "subjects": [{"kind": "Group", "name": group}]},
    ]  # fmt: skip


BASIC = _role("system:basic-user", ("create", "authorization.k8s.io", "selfsubjectaccessreviews"))
PATHS = _role("system:discovery", urls=["/api", "/api/*", "/openid/v1/jwks", "/version/"])


def _world(*objects: Obj) -> impact.FileWorld:
    there = [{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "web", "namespace": "shop"}}]
    items = {"apiVersion": "v1", "kind": "List", "items": [*there, *BASIC, *PATHS, *objects]}
    return impact.FileWorld(json.dumps(items), complete=True)


def _line(who: str, verb: str, resource: str, name: str, at: str, code: int = 200, **more: Any) -> str:
    when = f"2026-12-24T{at}Z"
    extra = {"authentication.kubernetes.io/pod-name": [more["pod"]]} if "pod" in more else {}
    return json.dumps({
        "kind": "Event", "auditID": more.get("id", f"{who}{verb}{name}{at}"), "level": "Metadata",
        "stage": more.get("stage", "ResponseComplete"), "verb": verb, "user": {"username": who, "extra": extra},
        **({"impersonatedUser": {"username": more["acts"]}} if "acts" in more else {}),
        "objectRef": {"resource": resource, "namespace": more.get("ns", "shop"), "name": name,
                      "subresource": more.get("sub", "")},
        "requestReceivedTimestamp": when, "stageTimestamp": when, "sourceIPs": [more.get("source", "10.1.0.9")],
        "requestURI": "/x", "responseStatus": {"code": code},
    })  # fmt: skip


def _log(*more: str, seconds: int = 1500, skip: range = range(0)) -> list[tuple[str, list[str]]]:
    steady = [_line("system:x", "list", "pods", "", f"10:{s // 60:02}:{s % 60:02}") for s in range(seconds)
              if s not in skip]  # fmt: skip
    return [("a", [*steady, *more])]


MINE = _line("ann", "get", "secrets", SECRET, "10:02:00")


def _check(*more: str, **kw: Any) -> Obj:
    return decoy.check(_log(*more, **kw), "shop", "deployer", ["ann"], ["backup"])


def test_the_objects_open_nothing_and_do_not_say_what_they_are() -> None:
    r = decoy.make(_world(), "shop", "deployer")
    assert (r["verdict"], decoy.exit_code(r), r["may"]) == ("harmless", 0, "")
    account, secret = r["objects"]
    assert account["kind"] == "ServiceAccount" and secret["type"] == "kubernetes.io/service-account-token"
    said = json.dumps(r["objects"]).lower()
    assert not any(x in said for x in ("decoy", "kube-noob", "honey", "trap", "canary"))


@pytest.mark.parametrize(
    "rule",
    [("create", "project.openshift.io", "projectrequests"), ("get", "", "secrets"), ("*", "*", "*"), ("list", "", "*")],
)
@pytest.mark.parametrize("group", ["system:authenticated", "system:serviceaccounts", "system:serviceaccounts:shop"])
def test_an_account_that_gets_rights_by_a_group_is_no_decoy(rule: tuple[str, str, str], group: str) -> None:
    world = _world(*_role("wide", rule, group=group))
    with pytest.raises(decoy.DecoyError, match="would not be harmless"):
        decoy.make(world, "shop", "deployer")
    r = decoy.make(world, "shop", "deployer", anyway=True)
    assert r["verdict"] == "not-harmless" and decoy.exit_code(r) == 1 and "more than a decoy should" in decoy.made(r)


def test_what_every_account_may_look_at_is_said_and_not_refused() -> None:
    r = decoy.make(_world(*_role("console", ("list", "console.openshift.io", "consolelinks"))), "shop", "deployer")
    assert r["verdict"] == "harmless" and "list consolelinks.console.openshift.io" in decoy.made(r)


def test_a_name_in_use_is_refused_and_roles_that_were_not_read_are_said() -> None:
    with pytest.raises(decoy.DecoyError, match="already"):
        decoy.make(_world(), "shop", "web")
    alone = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "web", "namespace": "shop"}}
    r = decoy.make(impact.FileWorld(json.dumps(alone)), "shop", "deployer")
    assert r["verdict"] == "not-determined" and decoy.exit_code(r) == 5 and "clusterroles" in decoy.made(r)


def test_who_can_find_it_is_said() -> None:
    reads = _role("reader", ("get", "", "secrets"), group="ops")
    role = {"apiVersion": RBAC, "kind": "Role", "metadata": {"name": "r", "namespace": "bank"},
            "rules": [{"verbs": ["get"], "apiGroups": [""], "resources": ["secrets"]}]}  # fmt: skip
    bind = {"apiVersion": RBAC, "kind": "RoleBinding", "metadata": {"name": "r", "namespace": "bank"},
            "roleRef": {"kind": "Role", "name": "r"}, "subjects": [{"kind": "User", "name": "far"}]}  # fmt: skip
    assert decoy.make(_world(*reads, role, bind), "shop", "deployer")["finders"] == ["Group ops"]


def test_whoever_reads_it_or_uses_its_token_is_named() -> None:
    r = _check(
        MINE,
        _line("system:serviceaccount:shop:web", "get", "secrets", SECRET, "10:05:00", pod="web-1"),
        _line(ME, "list", "secrets", "", "10:06:00", 403, source="6.6.6.6"),
        _line("eve", "create", "serviceaccounts", "deployer", "10:07:00", sub="token"),
        _line("mallory", "get", "secrets", SECRET, "10:08:00", 403),
    )
    assert (r["verdict"], decoy.exit_code(r)) == ("touched", 1)
    assert [x["who"] for x in r["read"]] == ["system:serviceaccount:shop:web", "eve", "mallory"], "a refusal too"
    assert r["used"][0]["from"] == "6.6.6.6"
    said = decoy.text(r)
    assert "respond web-1 -n shop" in said and "(refused)" in said


def test_a_silence_counts_only_after_a_touch_of_ones_own_and_without_a_gap() -> None:
    assert (_check(MINE)["verdict"], decoy.exit_code(_check(MINE))) == ("quiet", 0)
    assert _check()["verdict"] == "not-determined", "nobody showed that the log would have it"
    assert _check(_line("ann", "get", "secrets", SECRET, "10:02:00", 403))["verdict"] == "not-determined"
    assert _check(MINE, skip=range(600, 900))["verdict"] == "not-determined", "a gap after it"
    assert _check(MINE, skip=range(30, 90))["verdict"] == "quiet", "a gap before it"
    assert _check(MINE, "{ cut")["verdict"] == "not-determined"


def test_nobody_hides_behind_the_tester_or_by_making_it_anew() -> None:
    behind = _line("eve", "get", "secrets", SECRET, "10:05:00", acts="ann")
    assert _check(MINE, behind)["read"][0]["who"] == "eve as ann"
    first = _line("ann", "create", "secrets", SECRET, "10:01:00", 201)
    ask = _line("ann2", "get", "secrets", SECRET, "10:00:59", 404)
    assert _check(ask, first, MINE)["verdict"] == "quiet", "kubectl apply asks before it makes it"
    r = _check(ask, first, MINE, _line("eve", "get", "secrets", SECRET, "10:05:00"),
               _line("eve", "delete", "secrets", SECRET, "10:06:00"),
               _line("eve", "create", "secrets", SECRET, "10:06:01", 201))  # fmt: skip
    assert [x["what"].split()[0] for x in r["read"]] == ["get", "delete", "create"]


def test_what_the_cluster_and_named_tools_do_is_no_touch() -> None:
    r = _check(
        MINE,
        _line("system:serviceaccount:kube-system:tokens-controller", "update", "secrets", SECRET, "10:03:00"),
        _line("system:apiserver", "patch", "secrets", SECRET, "10:03:01"),
        _line("backup", "get", "secrets", SECRET, "10:03:02"),
        _line("system:serviceaccount:argocd:argo", "list", "secrets", "", "10:03:03", ns=""),
        _line("eve", "get", "secrets", SECRET, "10:03:04", ns="other"),
    )
    assert r["verdict"] == "quiet" and r["listedBy"] == [{"who": "system:serviceaccount:argocd:argo", "times": 1}]


def test_one_request_is_counted_once_for_all_its_stages() -> None:
    two = [
        _line("eve", "get", "secrets", SECRET, "10:05:00", id="1", stage=s)
        for s in ("ResponseStarted", "ResponseComplete")
    ]
    assert len(_check(MINE, *two)["read"]) == 1


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f, log = tmp_path / "rbac.json", tmp_path / "audit.log"
    items = [{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "web", "namespace": "shop"}},
             {"apiVersion": RBAC, "kind": "Role", "metadata": {"name": "a", "namespace": "shop"},
              "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]},
             {"apiVersion": RBAC, "kind": "RoleBinding", "metadata": {"name": "a", "namespace": "shop"},
              "roleRef": {"kind": "Role", "name": "a"},
              "subjects": [{"kind": "User", "name": "eve\x1b[2J\u202e", "apiGroup": "rbac.authorization.k8s.io"}]},
             *BASIC, *PATHS]  # fmt: skip
    f.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}), encoding="utf-8")
    assert main(["decoy", "make", "shop/deployer", "-f", str(f)]) == 0
    out = capsys.readouterr()
    assert [d.data["kind"] for d in load_documents(out.out)] == ["ServiceAccount", "Secret"]
    assert "keep the name to yourself" in out.err and "eve" in out.err
    assert "\x1b" not in out.err and "\u202e" not in out.err
    log.write_text("\n".join(_log(MINE)[0][1]), encoding="utf-8")
    ask = ["decoy", "check", "shop/deployer", "--audit-log", str(log)]
    assert main([*ask, "--tested-by", "ann"]) == 0 and "quiet" in capsys.readouterr().out
    assert main(ask) == 1, "without a tester, that is somebody"
    assert main(["decoy", "make", "deployer", "-f", str(f)]) == 2


def test_a_silence_is_as_long_as_it_says_and_a_missing_file_ends_it() -> None:
    assert _check(MINE)["verdict"] == "quiet"
    short = _check(MINE, seconds=600)
    assert short["verdict"] == "not-determined" and "less than 10 minutes" in " ".join(short["notDetermined"])
    ((_, lines),) = _log(MINE)
    parts = [("a", lines[:300]), ("b", [*lines[1100:]])]
    r = decoy.check(parts, "shop", "deployer", ["ann"])
    assert r["verdict"] == "not-determined" and any("a rotated file" in x for x in r["notDetermined"])


def test_taking_the_account_away_is_a_touch_and_marking_it_is_not() -> None:
    assert _check(MINE, _line("eve", "delete", "serviceaccounts", "deployer", "10:09:00"))["verdict"] == "touched"
    assert _check(MINE, _line("argocd", "patch", "serviceaccounts", "deployer", "10:09:00"))["verdict"] == "quiet"


def test_what_a_named_tool_read_is_said() -> None:
    r = _check(MINE, _line("backup", "get", "secrets", SECRET, "10:09:00"))
    assert r["verdict"] == "quiet" and r["expected"] == [{"who": "backup", "times": 1}]
    assert "backup (1)" in decoy.text(r)


def test_a_name_with_a_new_line_forges_no_line_of_the_report() -> None:
    said = decoy.text(_check(_line("eve\nkube-noob decoy check: quiet: nobody", "get", "secrets", SECRET, "10:09:00")))
    assert sum(x.startswith("kube-noob decoy check:") for x in said.splitlines()) == 1


# -- what an independent review found ------------------------------------------------------------------------------


@pytest.mark.parametrize("code", [403, 409])
def test_a_create_that_was_refused_wipes_nothing_out(code: int) -> None:
    """The line for the request that was received has no answer in it, and is not a creation."""
    again = {"who": "eve", "verb": "create", "resource": "secrets", "name": SECRET, "at": "10:06:00"}
    received = json.loads(_line(**again, id="z", stage="RequestReceived"))
    del received["responseStatus"]
    r = _check(MINE, _line("eve", "get", "secrets", SECRET, "10:05:00"), json.dumps(received),
               _line(**again, id="z", code=code))  # fmt: skip
    assert r["verdict"] == "touched" and len(r["read"]) == 2 and not r["madeBy"]


@pytest.mark.parametrize("first", [True, False])
def test_making_it_anew_hides_nothing_where_the_log_begins_after_the_first_time(first: bool) -> None:
    made = [_line("ann", "create", "secrets", SECRET, "10:01:00", 201)] if first else []
    r = _check(*made, MINE, _line("eve", "get", "secrets", SECRET, "10:05:00"),
               _line("eve", "delete", "secrets", SECRET, "10:05:30"),
               _line("eve", "create", "secrets", SECRET, "10:06:00", 201))  # fmt: skip
    assert [x["what"].split()[0] for x in r["read"]] == ["get", "delete", "create"]


def test_asking_for_it_before_it_is_there_is_no_touch_and_afterwards_it_is() -> None:
    made = _line("argocd", "create", "secrets", SECRET, "10:01:00", 201)
    r = _check(_line("argocd", "get", "secrets", SECRET, "10:00:30", 404), made, MINE)
    assert r["verdict"] == "quiet" and "made by argocd at" in decoy.text(r)
    assert _check(made, MINE, _line("eve", "get", "secrets", SECRET, "10:05:00", 404))["verdict"] == "touched"


@pytest.mark.parametrize("line", [
    _line("eve", "deletecollection", "secrets", "", "10:05:00"),
    _line("eve", "deletecollection", "serviceaccounts", "", "10:05:00"),
    _line("eve", "delete", "namespaces", "shop", "10:05:00"),
])  # fmt: skip
def test_taking_everything_away_takes_the_decoy_too(line: str) -> None:
    r = _check(MINE, line)
    assert r["verdict"] == "touched" and r["takenAwayAt"]
    by_us = json.loads(line)
    by_us["user"]["username"] = "ann"
    r = _check(MINE, json.dumps(by_us))
    assert r["verdict"] == "not-determined" and "was taken away then" in " ".join(r["notDetermined"])


def test_a_review_of_its_token_is_a_use_of_it_and_a_read_that_found_nothing_is_no_test() -> None:
    review = json.loads(_line("system:node:n1", "create", "tokenreviews", "", "10:05:00", 201))
    review["responseObject"] = {"status": {"user": {"username": ME}}}
    r = _check(MINE, json.dumps(review))
    assert r["verdict"] == "touched" and r["used"][0]["what"] == "had its token checked"
    assert _check(_line("ann", "get", "secrets", SECRET, "10:02:00", 404))["since"] is None


def test_a_pull_secret_that_openshift_makes_for_every_account_is_no_touch() -> None:
    who = "system:serviceaccount:openshift-infra:serviceaccount-pull-secrets-controller"
    line = _line(who, "create", "serviceaccounts", "deployer", "10:05:00", 201, sub="token")
    assert _check(MINE, line)["verdict"] == "quiet"
    assert _check(MINE, line.replace("openshift-infra", "default"))["verdict"] == "touched"


def test_a_second_file_with_too_few_events_to_show_a_gap_is_said() -> None:
    few = [_line("system:x", "list", "pods", "", at) for at in ("10:00:00", "10:24:59")]
    r = decoy.check([*_log(MINE), ("b", few)], "shop", "deployer", ["ann"])
    assert r["verdict"] == "not-determined" and "1 of its files" in " ".join(r["notDetermined"])


@pytest.mark.parametrize("url", ["*", "/logs/*", "/metrics", "/apiserver-admin/dump", "/healthz-x"])
def test_a_path_that_tells_something_is_no_harmless_right(url: str) -> None:
    with pytest.raises(decoy.DecoyError, match="not be harmless"):
        decoy.make(_world(*_role("more", urls=[url])), "shop", "deployer")


@pytest.mark.parametrize("rule", [
    ("get", "", "services/proxy"), ("list", "apps", "deployments"), ("get", "bitnami.com", "sealedsecrets"),
    ("list", "rbac.authorization.k8s.io", "clusterrolebindings"), ("get", "*", "clusterroles"),
])  # fmt: skip
def test_a_look_that_tells_something_is_no_harmless_right(rule: tuple[str, str, str]) -> None:
    with pytest.raises(decoy.DecoyError, match="not be harmless"):
        decoy.make(_world(*_role("more", rule)), "shop", "deployer")


def test_what_openshift_lets_every_account_do_is_harmless() -> None:
    held = _role(
        "basic-user", ("create", "authorization.openshift.io", "selfsubjectrulesreviews"),
        ("list", "project.openshift.io", "projects"), ("get", "rbac.authorization.k8s.io", "clusterroles"),
        ("impersonate", "authentication.k8s.io", "userextras/scopes.authorization.openshift.io"),
        ("create", "build.openshift.io", "buildconfigs/webhooks"), ("create", "", "builds/source"),
        ("get", "console.openshift.io", "consolelinks"),
        ("list", "certificates.k8s.io", "clustertrustbundles"),
        ("get", "config.openshift.io", "clusterversions/status"),
    )  # fmt: skip
    r = decoy.make(_world(*held), "shop", "deployer")
    assert r["verdict"] == "harmless" and "consolelinks" in r["may"]


def test_a_role_put_together_from_others_is_followed_in_files() -> None:
    part = {"apiVersion": RBAC, "kind": "ClusterRole", "metadata": {"name": "part", "labels": {"a": "b"}},
            "rules": [{"verbs": ["*"], "apiGroups": ["*"], "resources": ["*"]}]}  # fmt: skip
    whole, bind = _role("whole")
    whole = {**whole, "aggregationRule": {"clusterRoleSelectors": [{"matchLabels": {"a": "b"}}]}, "rules": None}
    with pytest.raises(decoy.DecoyError, match="not be harmless"):
        decoy.make(_world(part, whole, bind), "shop", "deployer")


def test_everybody_who_can_get_at_it_is_named_and_forges_no_line() -> None:
    def user(name: str, resource: str, verb: str, names: list[str] | None = None) -> list[Obj]:
        role, bind = _role(name.split(maxsplit=1)[0], (verb, "", resource))
        role["rules"][0] |= {"resourceNames": names} if names else {}
        return [role, {**bind, "subjects": [{"kind": "User", "name": name}]}]

    r = decoy.make(_world(*user("lists", "secrets", "list"), *user("named", "secrets", "get", [SECRET]),
                          *user("other", "secrets", "get", ["db"]), *user("mints", "serviceaccounts/token", "create"),
                          *user("pods\nFORGED", "pods", "create")), "shop", "deployer")  # fmt: skip
    assert r["finders"] == ["User lists", "User mints", "User named"] and r["mounters"] == ["User pods\nFORGED"]
    assert "who can mount it into a pod: User pods FORGED" in decoy.made(r)

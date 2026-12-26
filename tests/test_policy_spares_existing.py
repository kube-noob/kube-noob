"""`kube-noob policy generate --spare-existing` (G672): only what a change adds is refused."""

from __future__ import annotations

import copy
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.cli import main
from kube_noob.generate import existing
from kube_noob.generate import policies as pol
from tests import policy_corpus
from tests.policy_cel import failures
from tests.test_policy_generate import PLATFORMS, _fixture, _fixture_cases

Obj = dict[str, Any]
MAKER = "system:serviceaccount:kube-system:replicaset-controller"


def policy(rule: str, platform: str = "kubernetes", version: str | None = None, spare: bool = True, **more: Any) -> Obj:
    data = _fixture(rule)
    c = pol.checks_for(platform, version, tuple(data.get("allowedRegistries") or ()))[rule]
    return pol.documents(c, more.get("engine", "vap"), "enforce", platform, spare_existing=spare)[0]


def deployment(*containers: Obj, **spec: Any) -> Obj:
    held = [{"image": "registry.example.com/a:1", **c} for c in containers]
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": "shop"},
            "spec": {"replicas": 1, "template": {"metadata": {}, "spec": {"containers": held, **spec}}}}  # fmt: skip


ROOT = {"name": "a", "securityContext": {"privileged": True}}


def change(rule: str, old: Obj, new: Obj, **more: Any) -> bool:
    """Whether the update is let through."""
    return not failures(policy(rule, **more), new, operation="UPDATE", old=old)


@pytest.mark.parametrize(("rule", "platform", "version"), _fixture_cases())
@pytest.mark.parametrize("engine", pol.ENGINES)
def test_every_rule_spares_what_was_there_and_nothing_new(
    rule: str, platform: str, version: str | None, engine: pol.Engine
) -> None:
    data = _fixture(rule)
    p = policy(rule, platform, version, engine=engine)
    good = [d for d in yaml.safe_load_all(data["good"]) if d]
    for bad in [d for d in yaml.safe_load_all(data["bad"]) if d]:
        if not failures(p, bad):
            continue
        assert failures(p, bad) == failures(policy(rule, platform, version, spare=False), bad)
        if "UPDATE" not in p["spec"]["matchConstraints"]["resourceRules"][0]["operations"]:
            continue
        named = copy.deepcopy(bad)
        named["metadata"].setdefault("labels", {})["team"] = "a"
        assert not failures(p, named, operation="UPDATE", old=bad), "what was there is refused"
        for d in good:
            if d["kind"] == bad["kind"]:
                assert not failures(p, d, operation="UPDATE", old=bad), "a repair is refused"
                assert failures(p, bad, operation="UPDATE", old=d), "a new mistake is let through"


@pytest.mark.parametrize(("platform", "version"), PLATFORMS)
def test_a_change_of_an_object_that_was_fine_is_judged_as_before(platform: str, version: str | None) -> None:
    """On random pairs: never stricter than without the option, and the same where the old object broke no rule."""
    checks = pol.checks_for(platform, version, policy_corpus_registries())
    pairs = []
    for c in checks.values():
        plain, kind = (pol.documents(c, "vap", "enforce", platform, spare_existing=x)[0] for x in (False, True))
        pairs.append((plain, kind))
    objects = policy_corpus.corpus(seed=672, n=70, openshift=platform != "kubernetes")
    by_kind: dict[str, list[Obj]] = {}
    for o in objects:
        by_kind.setdefault(o["kind"], []).append(o)
    same = spared = 0
    for held in by_kind.values():
        for was, now in pairwise(held):
            for plain, kind in pairs:
                strict = failures(plain, now, operation="UPDATE", old=was)
                lax = failures(kind, now, operation="UPDATE", old=was)
                assert len(lax) <= len(strict)
                assert failures(plain, now) == failures(kind, now)
                if not failures(plain, was, operation="UPDATE", old=was):
                    assert lax == strict
                    same += bool(strict)
                spared += len(lax) < len(strict)
    assert same > 5 and spared > 5


def policy_corpus_registries() -> tuple[str, ...]:
    return ("quay.io/my-org",)


# -- one by one --------------------------------------------------------------------------------------------------------


def test_a_container_is_spared_by_its_name() -> None:
    old = deployment(ROOT)
    assert change("KN-S001", old, deployment(ROOT | {"image": "registry.example.com/a:2"}))
    assert change("KN-S001", old, deployment(ROOT, {"name": "b"}))
    assert not change("KN-S001", old, deployment(ROOT, ROOT | {"name": "b"}))
    assert not change("KN-S001", old, deployment({"name": "a"}, ROOT | {"name": "b"}))
    # It was fine under this name, and is not any more.
    assert not change("KN-S001", deployment({"name": "a"}), old)


def test_what_the_pod_gave_a_container_counts() -> None:
    safe = {"runAsNonRoot": True, "runAsUser": 1000}
    old = deployment({"name": "a"}, securityContext=safe)
    assert not change("KN-S003", old, deployment({"name": "a"}))
    assert change(
        "KN-S003", deployment({"name": "a"}), deployment({"name": "a"}, {"name": "b", "securityContext": safe})
    )


def test_a_volume_is_spared_word_for_word() -> None:
    at = [{"name": "v", "hostPath": {"path": "/var/log"}}]
    old = deployment({"name": "a"}, volumes=at)
    assert change("KN-S010", old, deployment({"name": "a"}, {"name": "b"}, volumes=at))
    assert not change("KN-S010", old, deployment({"name": "a"}, volumes=[{"name": "v", "hostPath": {"path": "/"}}]))
    assert not change("KN-S010", deployment({"name": "a"}), old)


def test_a_binding_to_cluster_admin_takes_nobody_new() -> None:
    def binding(*names: str) -> Obj:
        return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "b"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
                "subjects": [{"kind": "User", "name": n} for n in names]}  # fmt: skip

    labelled = binding("ann")
    labelled["metadata"]["labels"] = {"team": "a"}
    assert change("KN-S016", binding("ann"), labelled)
    assert not change("KN-S016", binding("ann"), binding("ann", "bob"))
    assert change("KN-S016", binding("ann", "bob"), binding("bob"))
    assert change("KN-S016", binding("ann", "bob"), binding("bob", "ann"))


def test_a_role_takes_no_new_wildcard() -> None:
    def role(*verbs: str) -> Obj:
        rules = [
            {"apiGroups": [""], "resources": [r], "verbs": [v]}
            for r, v in zip(("pods", "secrets"), verbs, strict=False)
        ]
        return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                "metadata": {"name": "r", "namespace": "shop"}, "rules": rules}  # fmt: skip

    assert change("KN-S015", role("*"), role("*", "get"))
    assert not change("KN-S015", role("*"), role("*", "*"))


def test_an_scc_takes_nobody_new() -> None:
    scc = {"apiVersion": "security.openshift.io/v1", "kind": "SecurityContextConstraints", "metadata": {"name": "s"},
           "allowPrivilegedContainer": True, "users": ["a"], "groups": []}  # fmt: skip
    more: Obj = {"platform": "openshift", "version": "4.20"}
    assert change("KN-S019", scc, scc | {"metadata": {"name": "s", "labels": {"a": "b"}}}, **more)
    assert not change("KN-S019", scc, scc | {"users": ["a", "b"]}, **more)
    assert not change("KN-S019", scc, scc | {"allowHostNetwork": True}, **more)
    assert change("KN-S019", scc | {"users": ["a", "b"], "groups": None}, scc, **more)
    assert change("KN-S019", scc, scc | {"users": None}, **more)
    assert not change("KN-S019", scc | {"users": None}, scc, **more)


def test_an_ingress_takes_no_new_annotation_of_nginx() -> None:
    def ingress(**notes: str) -> Obj:
        held = {f"nginx.ingress.kubernetes.io/{k.replace('_', '-')}": v for k, v in notes.items() if k != "applied"}
        return {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "spec": {}, "metadata": {
            "name": "i", "namespace": "shop", "annotations": held | {"applied": notes.get("applied", "")}}}  # fmt: skip

    old = ingress(auth_method="POST")
    assert change("KN-N009", old, ingress(auth_method="POST", applied="kubectl writes this at each change"))
    assert not change("KN-N009", old, ingress(auth_method="POST", auth_proxy_set_headers="x"))


def named(kind: str, api: str = "v1", **body: Any) -> Obj:
    return {"apiVersion": api, "kind": kind, "metadata": {"name": "x", "namespace": "shop"}, **body}


def test_the_value_of_a_key_counts_and_not_only_its_name() -> None:
    old = named("ConfigMap", data={"app.properties": "log=info", "b": "db.password=hunter1"})
    assert not change("KN-S026", old, named("ConfigMap", data={**old["data"], "app.properties": "db.password=hunter2"}))
    assert change("KN-S026", old, named("ConfigMap", data={**old["data"], "app.properties": "log=debug"}))
    assert change("KN-S026", old, named("ConfigMap", data={"app.properties": "log=info"}))


def test_a_word_in_quotes_is_a_value() -> None:
    c = pol.checks_for("kubernetes", None, ("object.example.com",))["KN-S036"]
    p = pol.documents(c, "vap", "enforce", "kubernetes", spare_existing=True)[0]
    was, now = (deployment({"name": "a", "image": i}) for i in ("object.example.com/a:1", "registry.example.net/x:1"))
    assert failures(p, now, operation="UPDATE", old=was)
    assert existing.old("object.a == 'object.b' && variables.x == r'variables.y'") == (
        "oldObject.a == 'object.b' && variables.wasX == r'variables.y'"
    )


def test_what_would_make_it_worse_is_held() -> None:
    def service(*ips: str) -> Obj:
        return named("Service", spec={"externalIPs": list(ips)})

    assert not change("KN-N008", service("192.0.2.1"), service("192.0.2.1", "192.0.2.2"))
    assert change("KN-N008", service("192.0.2.1", "192.0.2.2"), service("192.0.2.2"))

    group = "rbac.authorization.k8s.io"

    def everybody(*names: str) -> Obj:
        return named("ClusterRoleBinding", f"{group}/v1", roleRef={"kind": "ClusterRole", "name": "view"},
                     subjects=[{"kind": "Group", "apiGroup": group, "name": n} for n in names])  # fmt: skip

    logged_in, nobody = "system:authenticated", "system:anonymous"
    if failures(policy("KN-S028"), everybody(logged_in)):
        assert not change("KN-S028", everybody(logged_in), everybody(logged_in, "system:unauthenticated"))
        assert change("KN-S028", everybody(logged_in, nobody), everybody(logged_in))
        assert change("KN-S028", everybody(logged_in), everybody(logged_in, "system:masters-of-nothing"))

    def policy_for(selector: Obj) -> Obj:
        world = [{"ipBlock": {"cidr": "0.0.0.0/0"}}]
        return named(
            "NetworkPolicy", "networking.k8s.io/v1", spec={"podSelector": selector, "ingress": [{"from": world}]}
        )

    web = {"matchLabels": {"app": "web"}}
    assert failures(policy("KN-N007"), policy_for(web))
    assert change("KN-N007", policy_for(web), policy_for(web))
    assert not change("KN-N007", policy_for(web), policy_for({}))
    assert not change("KN-N007", policy_for(web), policy_for({"matchLabels": {"app": "db"}}))
    assert change("KN-N007", policy_for({}), policy_for(web))
    assert change("KN-N007", policy_for(web), policy_for({"matchLabels": {"app": "web", "tier": "a"}}))

    first = deployment({"name": "a"}, securityContext={"seLinuxOptions": {"user": "u"}})
    worse = deployment({"name": "a"}, securityContext={"seLinuxOptions": {"user": "u", "type": "spc_t"}})
    assert change("KN-S042", first, copy.deepcopy(first)) and not change("KN-S042", first, worse)


def test_harmless_settings_of_nginx_stay_free() -> None:
    old = named("ConfigMap", data={"allow-snippet-annotations": "true", "proxy-body-size": "1m"})
    assert change("KN-N010", old, named("ConfigMap", data={**old["data"], "proxy-body-size": "8m"}))
    assert change("KN-N010", old, named("ConfigMap", data={**old["data"], "annotations-risk-level": "High"}))
    risk = {"annotations-risk-level": "Critical"}
    assert not change("KN-N010", old, named("ConfigMap", data={**old["data"], **risk}))
    both = named("ConfigMap", data={**old["data"], **risk})
    assert change("KN-N010", both, named("ConfigMap", data={**both["data"], "allow-snippet-annotations": "false"}))

    def ingress(*paths: str, **notes: str) -> Obj:
        held = [{"path": p, "pathType": "ImplementationSpecific"} for p in paths]
        o = named(
            "Ingress", "networking.k8s.io/v1", spec={"ingressClassName": "nginx", "rules": [{"http": {"paths": held}}]}
        )
        notes = {f"nginx.ingress.kubernetes.io/{k.replace('_', '-')}": v for k, v in notes.items()}
        return o | {"metadata": o["metadata"] | {"annotations": notes}}

    assert failures(policy("KN-N011"), ingress("/a"))
    assert change("KN-N011", ingress("/a"), ingress("/a", proxy_body_size="8m"))
    assert not change("KN-N011", ingress("/a"), ingress("/a", "/b"))
    by_note = ingress("/a")
    del by_note["spec"]["ingressClassName"]
    by_note["metadata"]["annotations"] = {"kubernetes.io/ingress.class": "nginx"}
    assert failures(policy("KN-N011"), by_note) and change("KN-N011", by_note, ingress("/a"))
    risky = ingress("/a", auth_method="POST", proxy_body_size="1m")
    assert change("KN-N009", risky, ingress("/a", auth_method="POST", proxy_body_size="8m"))
    assert change("KN-V019", risky, ingress("/a", auth_method="GET", proxy_body_size="8m"))
    assert not change("KN-V019", risky, ingress("/a", auth_method="GET", server_snippet="x"))


def test_the_pods_of_a_workload_from_before_are_made_again() -> None:
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web-x", "namespace": "shop",
           "ownerReferences": [{"kind": "ReplicaSet", "name": "web", "controller": True}]},
           "spec": {"containers": [ROOT]}}  # fmt: skip
    assert not failures(policy("KN-S001"), pod, username=MAKER)
    assert failures(policy("KN-S001", spare=False), pod, username=MAKER)
    # Anybody may write an ownerReference, and other accounts of kube-system are not a controller of workloads.
    assert failures(policy("KN-S001"), pod)
    assert failures(policy("KN-S001"), pod, username="system:serviceaccount:kube-system:other")
    assert failures(policy("KN-S001"), pod, username=MAKER, operation="UPDATE", old=pod | {"spec": {"containers": []}})


@pytest.mark.parametrize(
    ("text", "form"),
    [
        ("variables.containers.all(c, c.x == ')')", ("", "variables.containers", "c", "c.x == ')'")),
        (r"!has(object.a) || object.a.all(r, r.matches(r'\)\\'))",
         ("!has(object.a)", "object.a", "r", r"r.matches(r'\)\\')")),
        ("object.a.all(r, r) && object.b", None),
        ("!object.a.all(r, r)", None),
        ("!object.a.exists(r, r.b)", ("", "object.a", "r", "!(r.b)")),
        ("object.a.exists(r, r.b)", None),
    ],
)  # fmt: skip
def test_the_form_of_a_validation(text: str, form: Any) -> None:
    assert existing._tail(text) == form


@pytest.mark.parametrize(
    ("text", "parts"),
    [
        ("!has(object.a) || !((object.b) || (object.c == ')'))",
         ["!has(object.a) || !(object.b)", "!has(object.a) || !(object.c == ')')"]),
        ("!((object.b) || (object.c))", ["!(object.b)", "!(object.c)"]),
        ("!((object.b) && (object.c))", ["!((object.b) && (object.c))"]),
        ("!((object.b) || object.c)", ["!((object.b) || object.c)"]),
        ("object.b", ["object.b"]),
    ],
)  # fmt: skip
def test_a_condition_of_several_parts(text: str, parts: list[str]) -> None:
    assert existing._either(text) == parts


def test_the_command_writes_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "p.yaml"
    given = ["policy", "generate", "--rule", "KN-S001", "--engine", "vap", "--mode", "enforce", "-o", str(out)]
    assert main([*given, "--spare-existing"]) == 0
    text = out.read_text(encoding="utf-8")
    assert "kube-noob.io/existing" in text and "--spare-existing" in text
    assert main(given) == 0
    assert "oldObject" not in out.read_text(encoding="utf-8")
